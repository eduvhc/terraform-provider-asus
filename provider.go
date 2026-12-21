package main

import (
	"context"
	"net/netip"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type asusProvider struct{}

type providerModel struct {
	URL     types.String `tfsdk:"url"`
	LANCIDR types.String `tfsdk:"lan_cidr"`
}

type lan struct {
	router  *router
	network netip.Prefix
}

func (*asusProvider) Metadata(_ context.Context, _ provider.MetadataRequest, answer *provider.MetadataResponse) {
	answer.TypeName = "asus"
}

func (*asusProvider) Schema(_ context.Context, _ provider.SchemaRequest, answer *provider.SchemaResponse) {
	answer.Schema = schema.Schema{
		Description: "Sets an ASUS router's DHCP reservations. The sign-in comes from ASUS_ROUTER_USER and ASUS_ROUTER_PASSWORD.",
		Attributes: map[string]schema.Attribute{
			"url":      schema.StringAttribute{Required: true, Description: "The router's page, such as https://192.168.50.1:8443. Its own certificate is not checked."},
			"lan_cidr": schema.StringAttribute{Required: true, Description: "The IPv4 LAN network, such as 192.168.50.0/24. Reservations must be usable host addresses inside it."},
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
		answer.Diagnostics.AddError("No router sign-in", "Set ASUS_ROUTER_USER and ASUS_ROUTER_PASSWORD, through mise run router.")
	case networkErr != nil || !network.Addr().Is4() || network != network.Masked():
		answer.Diagnostics.AddError("Bad LAN subnet", "lan_cidr must be an IPv4 network such as 192.168.50.0/24.")
	default:
		answer.ResourceData = &lan{router: newRouter(config.URL.ValueString(), user, password), network: network}
	}
}

func (*asusProvider) DataSources(context.Context) []func() datasource.DataSource { return nil }

func (*asusProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{func() resource.Resource { return &reservations{} }}
}
