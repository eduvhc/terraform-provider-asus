package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	macPattern  = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)
	namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{1,31}$`)
)

const (
	userAgent       = "asusrouter-Android-DUTUtil-1.0.0.245"
	maxReservations = 64
)

var errSessionExpired = errors.New("the router session expired")

type reservation struct {
	Name, MAC, IP, DNS string
}

type router struct {
	base, user, password string
	client               *http.Client
	signedIn             bool
}

func newRouter(base, user, password string) *router {
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &router{base: strings.TrimRight(base, "/"), user: user, password: password,
		client: &http.Client{Timeout: 150 * time.Second, Transport: transport, Jar: jar}}
}

func (r *router) send(ctx context.Context, method, path string, body []byte, contentType, referer string) (string, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, r.base+path, reader)
	if err != nil {
		return "", err
	}
	request.Header.Set("User-Agent", userAgent)
	if referer != "" {
		request.Header.Set("Referer", r.base+referer)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := r.client.Do(request)
	if err != nil {
		return "", fmt.Errorf("the router at %s did not answer: %w", r.base, err)
	}
	defer response.Body.Close()
	bodyBytes, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s %s: the router answered %s", method, path, response.Status)
	}
	return string(bodyBytes), nil
}

func randomString(length int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, length)
	for i, value := range raw {
		out[i] = alphabet[int(value)%len(alphabet)]
	}
	return string(out), nil
}

func (r *router) reset() {
	jar, _ := cookiejar.New(nil)
	r.client.Jar = jar
	r.signedIn = false
}

func (r *router) signIn(ctx context.Context) error {
	if r.signedIn {
		return nil
	}
	id, err := randomString(10)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]string{"id": id})
	if err != nil {
		return err
	}
	body, err := r.send(ctx, http.MethodPost, "/get_Nonce.cgi", payload, "application/json", "/Main_Login.asp")
	if err != nil {
		return err
	}
	var nonceAnswer struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(body), &nonceAnswer); err != nil || nonceAnswer.Nonce == "" {
		return fmt.Errorf("the router did not give a sign-in nonce")
	}
	cnonce, err := randomString(32)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%s", r.user, nonceAnswer.Nonce, r.password, cnonce)))
	login := url.Values{
		"group_id":            {""},
		"action_mode":         {""},
		"action_script":       {""},
		"action_wait":         {"5"},
		"current_page":        {"Main_Login.asp"},
		"next_page":           {"index.asp"},
		"login_authorization": {hex.EncodeToString(sum[:])},
		"id":                  {id},
		"cnonce":              {cnonce},
		"login_captcha":       {""},
	}
	body, err = r.send(ctx, http.MethodPost, "/login_v2.cgi", []byte(login.Encode()), "application/x-www-form-urlencoded", "/Main_Login.asp")
	if err != nil {
		return err
	}
	var answer struct {
		Token       string `json:"asus_token"`
		ErrorStatus string `json:"error_status"`
	}
	parseErr := json.Unmarshal([]byte(body), &answer)
	if parseErr == nil && answer.Token != "" {
		r.signedIn = true
		return nil
	}
	if r.hasSessionCookie() {
		r.signedIn = true
		return nil
	}
	if answer.ErrorStatus != "" {
		return fmt.Errorf("the router refused the sign-in of %s (status %s)", r.user, answer.ErrorStatus)
	}
	return fmt.Errorf("the router refused the sign-in of %s", r.user)
}

func (r *router) hasSessionCookie() bool {
	baseURL, err := url.Parse(r.base)
	if err != nil {
		return false
	}
	for _, cookie := range r.client.Jar.Cookies(baseURL) {
		if cookie.Name == "asus_s_token" && cookie.Value != "" {
			return true
		}
	}
	return false
}

func (r *router) signOut(ctx context.Context) {
	if r.signedIn {
		_, _ = r.send(ctx, http.MethodGet, "/Logout.asp", nil, "", "/index.asp")
	}
	r.reset()
}

func (r *router) withSession(ctx context.Context, action func() error) error {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if err = r.signIn(ctx); err != nil {
			r.reset()
			return err
		}
		err = action()
		if !errors.Is(err, errSessionExpired) {
			r.signOut(ctx)
			return err
		}
		r.reset()
	}
	r.signOut(ctx)
	return err
}

func loginRedirect(body string) bool {
	trimmed := strings.TrimSpace(body)
	return strings.HasPrefix(trimmed, "<") && strings.Contains(trimmed, "Main_Login.asp")
}

func (r *router) nvramASCII(ctx context.Context, key string) (string, error) {
	hook := fmt.Sprintf("nvram_char_to_ascii(%s,%s)", key, key)
	body, err := r.send(ctx, http.MethodGet, "/appGet.cgi?"+url.Values{"hook": {hook}}.Encode(), nil, "", "/Advanced_DHCP_Content.asp")
	if err != nil {
		return "", err
	}
	if loginRedirect(body) {
		return "", errSessionExpired
	}
	var answer map[string]string
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return "", fmt.Errorf("the router's answer for %s was not JSON: %w", key, err)
	}
	raw, found := answer[key]
	if !found {
		return "", fmt.Errorf("the router did not return %s; its sign-in may have expired", key)
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("the router returned an unreadable %s: %w", key, err)
	}
	return decoded, nil
}

func parse(raw string) ([]reservation, error) {
	if raw == "" {
		return nil, nil
	}
	var list []reservation
	for _, chunk := range strings.Split(raw, "<") {
		if chunk == "" {
			continue
		}
		fields := strings.Split(chunk, ">")
		if len(fields) < 2 {
			return nil, fmt.Errorf("the router returned an unreadable reservation %q", chunk)
		}
		entry := reservation{MAC: strings.ToUpper(fields[0]), IP: fields[1]}
		if len(fields) > 2 {
			entry.DNS = fields[2]
		}
		if len(fields) > 3 {
			entry.Name = fields[3]
		}
		if !macPattern.MatchString(entry.MAC) {
			return nil, fmt.Errorf("the router returned a reservation with an unreadable MAC %q", fields[0])
		}
		if _, err := netip.ParseAddr(entry.IP); err != nil {
			return nil, fmt.Errorf("the router returned a reservation with an unreadable address %q", entry.IP)
		}
		list = append(list, entry)
	}
	return list, nil
}

func render(list []reservation) string {
	var out strings.Builder
	for _, entry := range list {
		fmt.Fprintf(&out, "<%s>%s>%s>%s", entry.MAC, entry.IP, entry.DNS, entry.Name)
	}
	return out.String()
}

func (r *router) readList(ctx context.Context) ([]reservation, error) {
	raw, err := r.nvramASCII(ctx, "dhcp_staticlist")
	if err != nil {
		return nil, err
	}
	return parse(raw)
}

func (r *router) list(ctx context.Context) ([]reservation, error) {
	var got []reservation
	err := r.withSession(ctx, func() error {
		var err error
		got, err = r.readList(ctx)
		return err
	})
	return got, err
}

func (r *router) waitForList(ctx context.Context, want []reservation) error {
	order := func(a, b reservation) int { return strings.Compare(a.MAC, b.MAC) }
	expected := slices.Clone(want)
	slices.SortFunc(expected, order)
	last := "the router did not answer"
	for attempt := 0; attempt < 12; attempt++ {
		got, err := r.readList(ctx)
		if err == nil {
			slices.SortFunc(got, order)
			if slices.Equal(got, expected) {
				return nil
			}
			last = fmt.Sprintf("the router holds %q", render(got))
		} else if errors.Is(err, errSessionExpired) {
			return err
		} else {
			last = err.Error()
		}
		if attempt < 11 {
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return fmt.Errorf("after the apply %s, not %q", last, render(expected))
}

func (r *router) replace(ctx context.Context, want []reservation) error {
	payload, err := json.Marshal(map[string]string{
		"action_mode":     "apply",
		"dhcp_static_x":   "1",
		"dhcp_staticlist": render(want),
		"rc_service":      "restart_dnsmasq",
	})
	if err != nil {
		return err
	}
	return r.withSession(ctx, func() error {
		body, err := r.send(ctx, http.MethodPost, "/applyapp.cgi", []byte(url.QueryEscape(string(payload))), "application/x-www-form-urlencoded", "/Advanced_DHCP_Content.asp")
		if err != nil {
			return err
		}
		if loginRedirect(body) {
			return errSessionExpired
		}
		var answer map[string]string
		if err := json.Unmarshal([]byte(body), &answer); err != nil {
			return fmt.Errorf("the router did not accept the reservation change: %w", err)
		}
		return r.waitForList(ctx, want)
	})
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

func validate(prefix netip.Prefix, list []reservation) []string {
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
