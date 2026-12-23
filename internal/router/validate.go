package router

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

func Removals(live, want []Reservation) []Reservation {
	declared := map[string]bool{}
	for _, entry := range want {
		declared[entry.MAC] = true
	}
	var gone []Reservation
	for _, entry := range live {
		if !declared[entry.MAC] {
			gone = append(gone, entry)
		}
	}
	return gone
}

func Describe(list []Reservation) string {
	names := make([]string, len(list))
	for i, entry := range list {
		name := entry.Name
		if name == "" {
			name = "unnamed"
		}
		names[i] = fmt.Sprintf("%s (%s %s)", name, entry.MAC, entry.IP)
	}
	return strings.Join(names, ", ")
}

func usableAddress(prefix netip.Prefix, addr netip.Addr) bool {
	if !addr.Is4() || !prefix.Contains(addr) {
		return false
	}
	masked := prefix.Masked()
	first := masked.Addr().As4()
	start := binary.BigEndian.Uint32(first[:])
	bits := masked.Bits()
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	last := start | ^mask
	lastAddr := netip.AddrFrom4([4]byte{byte(last >> 24), byte(last >> 16), byte(last >> 8), byte(last)})
	return addr != masked.Addr() && addr != lastAddr
}

func Validate(prefix netip.Prefix, list []Reservation) []string {
	var problems []string
	if len(list) > maxReservations {
		problems = append(problems, fmt.Sprintf("%d reservations: the router allows at most %d", len(list), maxReservations))
	}
	macs, ips := map[string]bool{}, map[string]bool{}
	for _, entry := range list {
		ip, ipErr := netip.ParseAddr(entry.IP)
		dnsErr := error(nil)
		if entry.DNS != "" {
			dns, err := netip.ParseAddr(entry.DNS)
			if err != nil || !dns.Is4() {
				dnsErr = errors.New("not an IPv4 address")
			}
		}
		switch {
		case !namePattern.MatchString(entry.Name):
			problems = append(problems, fmt.Sprintf("%q: a name is letters, digits, underscores or dashes, at least 2 and at most 32, starting with a letter or digit", entry.Name))
		case !macPattern.MatchString(entry.MAC):
			problems = append(problems, fmt.Sprintf("%s: %q is not an upper-case MAC like AA:BB:CC:DD:EE:FF", entry.Name, entry.MAC))
		case ipErr != nil || !usableAddress(prefix, ip):
			problems = append(problems, fmt.Sprintf("%s: %q is not a usable host address in the LAN subnet %s", entry.Name, entry.IP, prefix))
		case dnsErr != nil:
			problems = append(problems, fmt.Sprintf("%s: %q is not an IPv4 DNS server", entry.Name, entry.DNS))
		case macs[entry.MAC] || ips[entry.IP]:
			problems = append(problems, fmt.Sprintf("%s: %s or %s is reserved twice", entry.Name, entry.MAC, entry.IP))
		}
		macs[entry.MAC], ips[entry.IP] = true, true
	}
	return problems
}

func (r *Router) Removing(ctx context.Context, want []Reservation) ([]Reservation, error) {
	live, err := r.Reservations(ctx)
	if err != nil {
		return nil, err
	}
	return Removals(live, want), nil
}
