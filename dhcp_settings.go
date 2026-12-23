package main

import (
	"context"

	"github.com/eduvhc/terraform-provider-asus/internal/router"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type dhcpSettings struct{ lan *lan }

type settingsModel struct {
	Enabled            types.Bool     `tfsdk:"enabled"`
	PoolStart          types.String   `tfsdk:"pool_start"`
	PoolEnd            types.String   `tfsdk:"pool_end"`
	LeaseSeconds       types.Int64    `tfsdk:"lease_seconds"`
	Domain             types.String   `tfsdk:"domain"`
	Gateway            types.String   `tfsdk:"gateway"`
	DNS                []types.String `tfsdk:"dns"`
	AdvertiseRouterDNS types.Bool     `tfsdk:"advertise_router_dns"`
	WINS               types.String   `tfsdk:"wins"`
}

func (m settingsModel) settings() router.Settings {
	s := router.Settings{Enabled: m.Enabled.ValueBool(), AdvertiseRouterDNS: m.AdvertiseRouterDNS.ValueBool(),
		Start: m.PoolStart.ValueString(), End: m.PoolEnd.ValueString(), Domain: m.Domain.ValueString(),
		Gateway: m.Gateway.ValueString(), WINS: m.WINS.ValueString(), Lease: m.LeaseSeconds.ValueInt64()}
	if len(m.DNS) > 0 {
		s.DNS1 = m.DNS[0].ValueString()
	}
	if len(m.DNS) > 1 {
		s.DNS2 = m.DNS[1].ValueString()
	}
	return s
}

func settingsModelOf(s router.Settings) settingsModel {
	m := settingsModel{Enabled: types.BoolValue(s.Enabled), PoolStart: types.StringValue(s.Start), PoolEnd: types.StringValue(s.End),
		LeaseSeconds: types.Int64Value(s.Lease), Domain: types.StringValue(s.Domain), Gateway: types.StringValue(s.Gateway),
		AdvertiseRouterDNS: types.BoolValue(s.AdvertiseRouterDNS), WINS: types.StringValue(s.WINS)}
	for _, dns := range []string{s.DNS1, s.DNS2} {
		if dns != "" {
			m.DNS = append(m.DNS, types.StringValue(dns))
		}
	}
	return m
}

func (*dhcpSettings) Metadata(_ context.Context, request resource.MetadataRequest, answer *resource.MetadataResponse) {
	answer.TypeName = request.ProviderTypeName + "_dhcp_settings"
}

func (*dhcpSettings) Schema(_ context.Context, _ resource.SchemaRequest, answer *resource.SchemaResponse) {
	answer.Schema = schema.Schema{
		Description: "The router's DHCP server: its pool, lease time, domain, gateway and the DNS servers it hands out. Removing the resource leaves the router as it is.",
		Attributes: map[string]schema.Attribute{
			"enabled":              schema.BoolAttribute{Required: true, Description: "Whether the router's DHCP server runs."},
			"pool_start":           schema.StringAttribute{Required: true, Description: "The first address handed out to clients without a reservation."},
			"pool_end":             schema.StringAttribute{Required: true, Description: "The last address handed out to clients without a reservation."},
			"lease_seconds":        schema.Int64Attribute{Required: true, Description: "How long a lease lasts, from 120 to 604800 seconds."},
			"domain":               schema.StringAttribute{Required: true, Description: "The router's domain name, such as home.arpa."},
			"gateway":              schema.StringAttribute{Required: true, Description: "The default gateway clients are given."},
			"dns":                  schema.ListAttribute{Required: true, ElementType: types.StringType, Description: "One or two DNS servers clients are given."},
			"advertise_router_dns": schema.BoolAttribute{Required: true, Description: "Whether the router's own address is also given as a DNS server."},
			"wins":                 schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""), Description: "A WINS server, or empty."},
		},
	}
}

func (k *dhcpSettings) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	k.lan, _ = request.ProviderData.(*lan)
}

func (k *dhcpSettings) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, answer *resource.ModifyPlanResponse) {
	if k.lan == nil || request.Plan.Raw.IsNull() {
		return
	}
	var model settingsModel
	answer.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if answer.Diagnostics.HasError() || len(model.DNS) > 2 {
		if len(model.DNS) > 2 {
			answer.Diagnostics.AddError("Invalid DHCP settings", "dns takes one or two servers")
		}
		return
	}
	for _, value := range append([]types.String{model.PoolStart, model.PoolEnd, model.Domain, model.Gateway, model.WINS}, model.DNS...) {
		if value.IsUnknown() {
			return
		}
	}
	for _, problem := range router.ValidateSettings(k.lan.network, model.settings()) {
		answer.Diagnostics.AddError("Invalid DHCP settings", problem)
	}
}

func (k *dhcpSettings) Create(ctx context.Context, request resource.CreateRequest, answer *resource.CreateResponse) {
	var model settingsModel
	answer.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if answer.Diagnostics.HasError() {
		return
	}
	if err := k.lan.device.SetSettings(ctx, model.settings()); err != nil {
		answer.Diagnostics.AddError("Could not set the DHCP settings", err.Error())
		return
	}
	answer.Diagnostics.Append(answer.State.Set(ctx, &model)...)
}

func (k *dhcpSettings) Update(ctx context.Context, request resource.UpdateRequest, answer *resource.UpdateResponse) {
	var model settingsModel
	answer.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if answer.Diagnostics.HasError() {
		return
	}
	if err := k.lan.device.SetSettings(ctx, model.settings()); err != nil {
		answer.Diagnostics.AddError("Could not set the DHCP settings", err.Error())
		return
	}
	answer.Diagnostics.Append(answer.State.Set(ctx, &model)...)
}

func (k *dhcpSettings) Read(ctx context.Context, _ resource.ReadRequest, answer *resource.ReadResponse) {
	got, err := k.lan.device.Settings(ctx)
	if err != nil {
		answer.Diagnostics.AddError("Could not read the DHCP settings", err.Error())
		return
	}
	model := settingsModelOf(got)
	answer.Diagnostics.Append(answer.State.Set(ctx, &model)...)
}

func (*dhcpSettings) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {}
