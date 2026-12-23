package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
	"sync"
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

type Reservation struct {
	Name, MAC, IP, DNS string
}

type Router struct {
	base, user, password string
	client               *http.Client
	signedIn             bool
	session              sync.Mutex
}

func New(base, user, password string) *Router {
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &Router{base: strings.TrimRight(base, "/"), user: user, password: password,
		client: &http.Client{Timeout: 150 * time.Second, Transport: transport, Jar: jar}}
}

func (r *Router) send(ctx context.Context, method, path string, body []byte, contentType, referer string) (string, error) {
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

func (r *Router) reset() {
	jar, _ := cookiejar.New(nil)
	r.client.Jar = jar
	r.signedIn = false
}

func (r *Router) signIn(ctx context.Context) error {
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

func (r *Router) hasSessionCookie() bool {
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

func (r *Router) signOut(ctx context.Context) {
	if r.signedIn {
		_, _ = r.send(ctx, http.MethodGet, "/Logout.asp", nil, "", "/index.asp")
	}
	r.reset()
}

func (r *Router) Pin(fingerprint string) {
	want := strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))
	r.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the router presented no certificate")
			}
			sum := sha256.Sum256(raw[0])
			if got := hex.EncodeToString(sum[:]); got != want {
				return fmt.Errorf("the router presented a certificate with fingerprint %s, not the pinned %s", got, want)
			}
			return nil
		},
	}
}

func (r *Router) WithSession(ctx context.Context, action func() error) error {
	r.session.Lock()
	defer r.session.Unlock()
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

func (r *Router) nvramASCII(ctx context.Context, key string) (string, error) {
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
	Decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("the router returned an unreadable %s: %w", key, err)
	}
	return Decoded, nil
}

func (r *Router) nvramASCIIMany(ctx context.Context, keys []string) (map[string]string, error) {
	hooks := make([]string, len(keys))
	for i, key := range keys {
		hooks[i] = fmt.Sprintf("nvram_char_to_ascii(%s,%s)", key, key)
	}
	body, err := r.send(ctx, http.MethodGet, "/appGet.cgi?"+url.Values{"hook": {strings.Join(hooks, ";")}}.Encode(), nil, "", "/Advanced_DHCP_Content.asp")
	if err != nil {
		return nil, err
	}
	if loginRedirect(body) {
		return nil, errSessionExpired
	}
	var answer map[string]string
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, fmt.Errorf("the router's answer for %s was not JSON: %w", strings.Join(keys, ","), err)
	}
	if len(answer) == 0 {
		return nil, errSessionExpired
	}
	values := make(map[string]string, len(keys))
	for _, key := range keys {
		raw, found := answer[key]
		if !found {
			return nil, fmt.Errorf("the router did not return %s", key)
		}
		Decoded, err := url.PathUnescape(raw)
		if err != nil {
			return nil, fmt.Errorf("the router returned an unreadable %s: %w", key, err)
		}
		values[key] = Decoded
	}
	return values, nil
}

func parse(raw string) ([]Reservation, error) {
	if raw == "" {
		return nil, nil
	}
	var list []Reservation
	for _, chunk := range strings.Split(raw, "<") {
		if chunk == "" {
			continue
		}
		fields := strings.Split(chunk, ">")
		if len(fields) < 2 {
			return nil, fmt.Errorf("the router returned an unreadable reservation %q", chunk)
		}
		entry := Reservation{MAC: strings.ToUpper(fields[0]), IP: fields[1]}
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

func render(list []Reservation) string {
	var out strings.Builder
	for _, entry := range list {
		fmt.Fprintf(&out, "<%s>%s>%s>%s", entry.MAC, entry.IP, entry.DNS, entry.Name)
	}
	return out.String()
}

func (r *Router) readList(ctx context.Context) ([]Reservation, error) {
	raw, err := r.nvramASCII(ctx, "dhcp_staticlist")
	if err != nil {
		return nil, err
	}
	return parse(raw)
}

func (r *Router) Reservations(ctx context.Context) ([]Reservation, error) {
	var got []Reservation
	err := r.WithSession(ctx, func() error {
		var err error
		got, err = r.readList(ctx)
		return err
	})
	return got, err
}

func (r *Router) waitForList(ctx context.Context, want []Reservation) error {
	order := func(a, b Reservation) int { return strings.Compare(a.MAC, b.MAC) }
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

func (r *Router) postApply(ctx context.Context, payload map[string]string) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	body, err := r.send(ctx, http.MethodPost, "/applyapp.cgi", []byte(url.QueryEscape(string(raw))), "application/x-www-form-urlencoded", "/Advanced_DHCP_Content.asp")
	if err != nil {
		return err
	}
	if loginRedirect(body) {
		return errSessionExpired
	}
	var answer map[string]string
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return fmt.Errorf("the router did not accept the change: %w", err)
	}
	return nil
}

func (r *Router) Replace(ctx context.Context, want []Reservation) error {
	payload := map[string]string{
		"action_mode":     "apply",
		"dhcp_static_x":   "1",
		"dhcp_staticlist": render(want),
		"rc_service":      "restart_dnsmasq",
	}
	return r.WithSession(ctx, func() error {
		if err := r.postApply(ctx, payload); err != nil {
			return err
		}
		return r.waitForList(ctx, want)
	})
}
