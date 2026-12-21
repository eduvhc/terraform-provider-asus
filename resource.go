package main

import (
	"context"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type reservations struct{ lan *lan }

type entryModel struct {
	MAC types.String `tfsdk:"mac"`
	IP  types.String `tfsdk:"ip"`
	DNS types.String `tfsdk:"dns"`
}

type reservationsModel struct {
	Reservations map[string]entryModel `tfsdk:"reservations"`
}

func (*reservations) Metadata(_ context.Context, request resource.MetadataRequest, answer *resource.MetadataResponse) {
	answer.TypeName = request.ProviderTypeName + "_dhcp_reservations"
}

func (*reservations) Schema(_ context.Context, _ resource.SchemaRequest, answer *resource.SchemaResponse) {
	answer.Schema = schema.Schema{
		Description: "Every DHCP reservation of the router, by device name. The router holds one list, so this resource owns all of it: one made by hand and not named here is removed. Removing the resource leaves the router as it is.",
		Attributes: map[string]schema.Attribute{
			"reservations": schema.MapNestedAttribute{
				Required:    true,
				Description: "The devices, by name: letters, digits, underscores or dashes, at least two characters.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"mac": schema.StringAttribute{Required: true, Description: "The device's MAC address, upper case."},
					"ip":  schema.StringAttribute{Required: true, Description: "Its fixed address, a usable host address in the LAN subnet."},
					"dns": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""), Description: "Its DNS server, or empty for the router's DHCP DNS."},
				}},
			},
		},
	}
}

func (k *reservations) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	k.lan, _ = request.ProviderData.(*lan)
}

func (m reservationsModel) list() []reservation {
	list := make([]reservation, 0, len(m.Reservations))
	for name, entry := range m.Reservations {
		dns := entry.DNS.ValueString()
		if entry.DNS.IsUnknown() || entry.DNS.IsNull() {
			dns = ""
		}
		list = append(list, reservation{Name: name, MAC: entry.MAC.ValueString(), IP: entry.IP.ValueString(), DNS: dns})
	}
	slices.SortFunc(list, func(a, b reservation) int { return strings.Compare(a.Name, b.Name) })
	return list
}

func modelOf(list []reservation) reservationsModel {
	model := reservationsModel{Reservations: map[string]entryModel{}}
	for _, entry := range list {
		name := entry.Name
		if name == "" {
			name = "unnamed-" + strings.ReplaceAll(strings.ToLower(entry.MAC), ":", "")
		}
		model.Reservations[name] = entryModel{
			MAC: types.StringValue(entry.MAC),
			IP:  types.StringValue(entry.IP),
			DNS: types.StringValue(entry.DNS),
		}
	}
	return model
}

func (k *reservations) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, answer *resource.ModifyPlanResponse) {
	if k.lan == nil || request.Plan.Raw.IsNull() {
		return
	}
	var model reservationsModel
	answer.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if answer.Diagnostics.HasError() {
		return
	}
	for _, entry := range model.Reservations {
		if entry.MAC.IsUnknown() || entry.IP.IsUnknown() {
			return
		}
	}
	for _, problem := range validate(k.lan.network, model.list()) {
		answer.Diagnostics.AddError("Invalid reservation", problem)
	}
}

func (k *reservations) write(ctx context.Context, plan resource.CreateRequest, state *resource.CreateResponse) {
	var model reservationsModel
	state.Diagnostics.Append(plan.Plan.Get(ctx, &model)...)
	if state.Diagnostics.HasError() {
		return
	}
	if err := k.lan.router.replace(ctx, model.list()); err != nil {
		state.Diagnostics.AddError("Could not set the reservations", err.Error())
		return
	}
	state.Diagnostics.Append(state.State.Set(ctx, &model)...)
}

func (k *reservations) Create(ctx context.Context, request resource.CreateRequest, answer *resource.CreateResponse) {
	k.write(ctx, request, answer)
}

func (k *reservations) Update(ctx context.Context, request resource.UpdateRequest, answer *resource.UpdateResponse) {
	var model reservationsModel
	answer.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if answer.Diagnostics.HasError() {
		return
	}
	if err := k.lan.router.replace(ctx, model.list()); err != nil {
		answer.Diagnostics.AddError("Could not set the reservations", err.Error())
		return
	}
	answer.Diagnostics.Append(answer.State.Set(ctx, &model)...)
}

func (k *reservations) Read(ctx context.Context, _ resource.ReadRequest, answer *resource.ReadResponse) {
	list, err := k.lan.router.list(ctx)
	if err != nil {
		answer.Diagnostics.AddError("Could not read the reservations", err.Error())
		return
	}
	model := modelOf(list)
	answer.Diagnostics.Append(answer.State.Set(ctx, &model)...)
}

func (*reservations) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {}
