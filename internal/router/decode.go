package router

import (
	"regexp"
	"strings"
)

type Decoded struct {
	Private bool
	Kind    string
	Section string
}

type kindRule struct {
	pattern *regexp.Regexp
	kind    string
}

var (
	nameRules = []kindRule{
		{regexp.MustCompile(`watch`), "watch"},
		{regexp.MustCompile(`iphone|android|pixel|galaxy`), "phone"},
		{regexp.MustCompile(`ipad|tablet`), "tablet"},
		{regexp.MustCompile(`macbook|mbp|imac|laptop|desktop|zenbook|thinkpad`), "computer"},
		{regexp.MustCompile(`playstation|ps[45]|xbox|nintendo|steam ?deck`), "console"},
		{regexp.MustCompile(`bravia|roku|chromecast|firestick|\btv\b`), "tv"},
		{regexp.MustCompile(`printer`), "printer"},
		{regexp.MustCompile(`roborock|vacuum`), "robot"},
		{regexp.MustCompile(`camera|doorbell`), "camera"},
	}
	vendorRules = []kindRule{
		{regexp.MustCompile(`proxmox`), "guest"},
		{regexp.MustCompile(`sony interactive|nintendo`), "console"},
		{regexp.MustCompile(`roborock`), "robot"},
		{regexp.MustCompile(`epson|brother|bambu`), "printer"},
		{regexp.MustCompile(`tp-link|tapo|espressif`), "smart-home"},
		{regexp.MustCompile(`apple`), "apple"},
	}
	sections = map[string]string{
		"watch": "personal", "phone": "personal", "tablet": "personal", "computer": "personal",
		"console": "media", "tv": "media",
		"camera": "cameras",
		"plug":   "lights", "light": "lights",
		"hub": "appliances", "robot": "appliances", "printer": "appliances",
	}
	unsafeName = regexp.MustCompile(`[^a-z0-9]+`)
)

func Decode(mac, vendor, name string) Decoded {
	out := Decoded{Kind: "unknown"}
	if len(mac) >= 2 {
		first := strings.Index("0123456789ABCDEF", strings.ToUpper(mac[1:2]))
		out.Private = first >= 0 && first&2 != 0
	}
	label := strings.ToLower(name)
	for _, rule := range nameRules {
		if rule.pattern.MatchString(label) {
			out.Kind = rule.kind
			break
		}
	}
	if out.Kind == "unknown" {
		for _, rule := range vendorRules {
			if rule.pattern.MatchString(strings.ToLower(vendor)) {
				out.Kind = rule.kind
				break
			}
		}
	}
	out.Section = sections[out.Kind]
	return out
}

func SuggestName(mac, vendor, name string) string {
	base := name
	if base == "" {
		base = vendor
	}
	slug := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(base), "-"), "-")
	if len(slug) > 24 {
		slug = strings.Trim(slug[:24], "-")
	}
	tail := strings.ToLower(strings.ReplaceAll(mac, ":", ""))
	if len(tail) > 4 {
		tail = tail[len(tail)-4:]
	}
	if slug == "" {
		return "device-" + tail
	}
	return slug + "-" + tail
}
