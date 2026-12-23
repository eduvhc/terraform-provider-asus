package main

import (
	"context"

	"github.com/eduvhc/terraform-provider-asus/internal/router"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type clientsSource struct{ lan *lan }

type clientModel struct {
	MAC           types.String `tfsdk:"mac"`
	IP            types.String `tfsdk:"ip"`
	Name          types.String `tfsdk:"name"`
	Hostname      types.String `tfsdk:"hostname"`
	Vendor        types.String `tfsdk:"vendor"`
	Online        types.Bool   `tfsdk:"online"`
	Wired         types.Bool   `tfsdk:"wired"`
	Private       types.Bool   `tfsdk:"private_address"`
	Kind          types.String `tfsdk:"kind"`
	Section       types.String `tfsdk:"section"`
	SuggestedName types.String `tfsdk:"suggested_name"`
}

type clientsModel struct {
	Available types.Bool    `tfsdk:"available"`
	Clients   []clientModel `tfsdk:"clients"`
}

func (*clientsSource) Metadata(_ context.Context, request datasource.MetadataRequest, answer *datasource.MetadataResponse) {
	answer.TypeName = request.ProviderTypeName + "_clients"
}

func (*clientsSource) Schema(_ context.Context, _ datasource.SchemaRequest, answer *datasource.SchemaResponse) {
	text := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: description}
	}
	flag := func(description string) schema.BoolAttribute {
		return schema.BoolAttribute{Computed: true, Description: description}
	}
	answer.Schema = schema.Schema{
		Description: "Every device the router has seen, online or not, with what its MAC address and name say about it. Read only.",
		Attributes: map[string]schema.Attribute{
			"available": flag("Whether the router answered. When it did not, for example because a browser holds its one session, the read warns instead of failing and clients is empty."),
			"clients": schema.ListNestedAttribute{
				Computed:    true,
				Description: "The devices, ordered by MAC address.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"mac":             text("The MAC address, upper case."),
					"ip":              text("The address it last held."),
					"name":            text("The name given in the router, or its host name when none was given."),
					"hostname":        text("The name the device announced."),
					"vendor":          text("The maker the router resolved from the MAC address."),
					"online":          flag("Whether the device is connected now."),
					"wired":           flag("Whether it is on a cable rather than Wi-Fi."),
					"private_address": flag("Whether the MAC is locally administered, which phones, tablets and watches use as a private Wi-Fi address."),
					"kind":            text("What the name and maker say it is: watch, phone, tablet, computer, console, tv, camera, printer, robot, guest, smart-home, apple or unknown."),
					"section":         text("The dhcp.yml section that kind belongs to, empty when it needs a person to decide."),
					"suggested_name":  text("A reservation name that passes validation, from the name and the end of the MAC address."),
				}},
			},
		},
	}
}

func (k *clientsSource) Configure(_ context.Context, request datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	k.lan, _ = request.ProviderData.(*lan)
}

func (k *clientsSource) Read(ctx context.Context, _ datasource.ReadRequest, answer *datasource.ReadResponse) {
	found, err := k.lan.device.Clients(ctx)
	model := clientsModel{Available: types.BoolValue(err == nil), Clients: make([]clientModel, 0, len(found))}
	if err != nil {
		answer.Diagnostics.AddWarning("Could not read the router's devices", err.Error())
	}
	for _, c := range found {
		name := c.Nickname
		if name == "" {
			name = c.Hostname
		}
		info := router.Decode(c.MAC, c.Vendor, name)
		model.Clients = append(model.Clients, clientModel{
			MAC: types.StringValue(c.MAC), IP: types.StringValue(c.IP), Name: types.StringValue(name), Hostname: types.StringValue(c.Hostname),
			Vendor: types.StringValue(c.Vendor), Online: types.BoolValue(c.Online), Wired: types.BoolValue(c.Wired),
			Private: types.BoolValue(info.Private), Kind: types.StringValue(info.Kind), Section: types.StringValue(info.Section),
			SuggestedName: types.StringValue(router.SuggestName(c.MAC, c.Vendor, name)),
		})
	}
	answer.Diagnostics.Append(answer.State.Set(ctx, &model)...)
}
