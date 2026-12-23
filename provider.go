package main

import (
	"context"
	"net/netip"
	"os"

	"github.com/eduvhc/terraform-provider-asus/internal/router"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type asusProvider struct{}

type providerModel struct {
	URL            types.String `tfsdk:"url"`
	LANCIDR        types.String `tfsdk:"lan_cidr"`
	TLSFingerprint types.String `tfsdk:"tls_fingerprint"`
	TLSInsecure    types.Bool   `tfsdk:"tls_insecure"`
	MaxRemovals    types.Int64  `tfsdk:"max_removals"`
}

type lan struct {
	device      *router.Router
	network     netip.Prefix
	maxRemovals int64
}

func (*asusProvider) Metadata(_ context.Context, _ provider.MetadataRequest, answer *provider.MetadataResponse) {
	answer.TypeName = "asus"
}

func (*asusProvider) Schema(_ context.Context, _ provider.SchemaRequest, answer *provider.SchemaResponse) {
	answer.Schema = schema.Schema{
		Description: "Sets an ASUS router's DHCP server and reservations. The sign-in comes from ASUS_ROUTER_USER and ASUS_ROUTER_PASSWORD.",
		Attributes: map[string]schema.Attribute{
			"url":             schema.StringAttribute{Required: true, Description: "The router's page, such as https://192.168.50.1:8443."},
			"tls_fingerprint": schema.StringAttribute{Optional: true, Description: "The SHA-256 fingerprint of the router's own certificate, as printed by openssl x509 -fingerprint -sha256. Any other certificate is refused."},
			"tls_insecure":    schema.BoolAttribute{Optional: true, Description: "Skip the certificate check when no tls_fingerprint is set. Off by default."},
			"max_removals":    schema.Int64Attribute{Optional: true, Description: "How many reservations an apply may remove from the router, 0 by default. A larger removal stops the apply."},
			"lan_cidr":        schema.StringAttribute{Required: true, Description: "The IPv4 LAN network, such as 192.168.50.0/24. Reservations must be usable host addresses inside it."},
		},
	}
}

func (*asusProvider) Configure(ctx context.Context, request provider.ConfigureRequest, answer *provider.ConfigureResponse) {
	var config providerModel
	answer.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	if answer.Diagnostics.HasError() {
		return
	}
	user, password := os.Getenv("ASUS_ROUTER_USER"), os.Getenv("ASUS_ROUTER_PASSWORD")
	network, networkErr := netip.ParsePrefix(config.LANCIDR.ValueString())
	switch {
	case user == "" || password == "":
		answer.Diagnostics.AddError("No router sign-in", "Set ASUS_ROUTER_USER and ASUS_ROUTER_PASSWORD.")
	case networkErr != nil || !network.Addr().Is4() || network != network.Masked():
		answer.Diagnostics.AddError("Bad LAN subnet", "lan_cidr must be an IPv4 network such as 192.168.50.0/24.")
	case config.TLSFingerprint.ValueString() == "" && !config.TLSInsecure.ValueBool():
		answer.Diagnostics.AddError("No certificate pin", "Set tls_fingerprint to the router certificate's SHA-256 fingerprint, or tls_insecure to skip the check.")
	case config.MaxRemovals.ValueInt64() < 0:
		answer.Diagnostics.AddError("Bad max_removals", "max_removals cannot be negative.")
	default:
		device := router.New(config.URL.ValueString(), user, password)
		if config.TLSFingerprint.ValueString() != "" {
			device.Pin(config.TLSFingerprint.ValueString())
		}
		access := &lan{device: device, network: network, maxRemovals: config.MaxRemovals.ValueInt64()}
		answer.ResourceData = access
		answer.DataSourceData = access
	}
}

func (*asusProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{func() datasource.DataSource { return &clientsSource{} }}
}

func (*asusProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		func() resource.Resource { return &reservations{} },
		func() resource.Resource { return &dhcpSettings{} },
	}
}
