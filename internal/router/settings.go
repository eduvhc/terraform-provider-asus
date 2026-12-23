package router

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"time"
)

var domainPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,30}[A-Za-z0-9])?$`)

const (
	MinLease = 120
	MaxLease = 604800
)

type Settings struct {
	Enabled, AdvertiseRouterDNS bool
	Start, End, Domain, Gateway string
	DNS1, DNS2, WINS            string
	Lease                       int64
}

func flag(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

func (s Settings) payload() map[string]string {
	return map[string]string{
		"action_mode":      "apply",
		"rc_service":       "restart_dnsmasq",
		"dhcp_enable_x":    flag(s.Enabled),
		"dhcp_start":       s.Start,
		"dhcp_end":         s.End,
		"dhcp_lease":       strconv.FormatInt(s.Lease, 10),
		"lan_domain":       s.Domain,
		"dhcp_gateway_x":   s.Gateway,
		"dhcp_dns1_x":      s.DNS1,
		"dhcp_dns2_x":      s.DNS2,
		"dhcp_wins_x":      s.WINS,
		"dhcpd_dns_router": flag(s.AdvertiseRouterDNS),
	}
}

func (r *Router) readSettings(ctx context.Context) (Settings, error) {
	keys := make([]string, 0, 10)
	for key := range (Settings{}).payload() {
		if key != "action_mode" && key != "rc_service" {
			keys = append(keys, key)
		}
	}
	values, err := r.nvramASCIIMany(ctx, keys)
	if err != nil {
		return Settings{}, err
	}
	lease, err := strconv.ParseInt(values["dhcp_lease"], 10, 64)
	if err != nil {
		return Settings{}, fmt.Errorf("the router returned an unreadable lease time %q", values["dhcp_lease"])
	}
	return Settings{
		Enabled: values["dhcp_enable_x"] == "1", AdvertiseRouterDNS: values["dhcpd_dns_router"] == "1",
		Start: values["dhcp_start"], End: values["dhcp_end"], Domain: values["lan_domain"], Gateway: values["dhcp_gateway_x"],
		DNS1: values["dhcp_dns1_x"], DNS2: values["dhcp_dns2_x"], WINS: values["dhcp_wins_x"], Lease: lease,
	}, nil
}

func (r *Router) Settings(ctx context.Context) (Settings, error) {
	var got Settings
	err := r.WithSession(ctx, func() error {
		var err error
		got, err = r.readSettings(ctx)
		return err
	})
	return got, err
}

func (r *Router) SetSettings(ctx context.Context, want Settings) error {
	return r.WithSession(ctx, func() error {
		if err := r.postApply(ctx, want.payload()); err != nil {
			return err
		}
		last := "the router did not answer"
		for attempt := 0; attempt < 12; attempt++ {
			got, err := r.readSettings(ctx)
			switch {
			case err == nil && got == want:
				return nil
			case err == nil:
				last = fmt.Sprintf("the router holds %+v", got)
			default:
				last = err.Error()
				r.reset()
				if err := r.signIn(ctx); err != nil {
					last = err.Error()
				}
			}
			time.Sleep(time.Second)
		}
		return fmt.Errorf("after the apply %s, not %+v", last, want)
	})
}

func ValidateSettings(prefix netip.Prefix, s Settings) []string {
	var problems []string
	address := func(name, value string, required bool) netip.Addr {
		if value == "" && !required {
			return netip.Addr{}
		}
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is4() {
			problems = append(problems, fmt.Sprintf("%s %q is not an IPv4 address", name, value))
		}
		return addr
	}
	start, end, gateway := address("pool_start", s.Start, true), address("pool_end", s.End, true), address("gateway", s.Gateway, true)
	for name, addr := range map[string]netip.Addr{"pool_start": start, "pool_end": end, "gateway": gateway} {
		if addr.IsValid() && !usableAddress(prefix, addr) {
			problems = append(problems, fmt.Sprintf("%s %s is not a usable host address in the LAN subnet %s", name, addr, prefix))
		}
	}
	if start.IsValid() && end.IsValid() && end.Less(start) {
		problems = append(problems, fmt.Sprintf("pool_end %s is before pool_start %s", end, start))
	}
	address("dns", s.DNS1, true)
	address("dns", s.DNS2, false)
	address("wins", s.WINS, false)
	if s.DNS1 == "" && s.DNS2 != "" {
		problems = append(problems, "the second DNS server needs a first")
	}
	if s.Domain != "" && !domainPattern.MatchString(s.Domain) {
		problems = append(problems, fmt.Sprintf("domain %q is not a valid domain name", s.Domain))
	}
	if s.Lease < MinLease || s.Lease > MaxLease {
		problems = append(problems, fmt.Sprintf("lease_seconds %d must be between %d and %d", s.Lease, MinLease, MaxLease))
	}
	return problems
}
