package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

const loginRedirectBody = `<HTML><HEAD><script>window.top.location.href='/Main_Login.asp';</script></HEAD></HTML>`

type fake struct {
	*httptest.Server
	sync.Mutex
	list           string
	nonce          string
	token          string
	logins         int
	logouts        int
	applies        int
	rejectNextGet  bool
	user           string
	password       string
	values         map[string]string
	dropAfterApply bool
	clients        string
}

func newFake(t *testing.T, list string) *fake {
	f := &fake{list: list, user: "admin", password: "secret", values: map[string]string{
		"dhcp_enable_x": "1", "dhcp_start": "192.168.50.100", "dhcp_end": "192.168.50.254", "dhcp_lease": "86400",
		"lan_domain": "home.arpa", "dhcp_gateway_x": "192.168.50.1", "dhcp_dns1_x": "192.168.50.53", "dhcp_dns2_x": "",
		"dhcp_wins_x": "", "dhcpd_dns_router": "0"}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.Lock()
		defer f.Unlock()
		if r.Header.Get("User-Agent") != userAgent {
			http.Error(w, "bad user agent", http.StatusForbidden)
			return
		}
		signedIn := func() bool {
			cookie, err := r.Cookie("asus_s_token")
			return err == nil && f.token != "" && cookie.Value == f.token
		}()
		switch r.URL.Path {
		case "/get_Nonce.cgi":
			var request struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.ID) != 10 {
				http.Error(w, "bad nonce request", http.StatusBadRequest)
				return
			}
			f.nonce = "nonce-" + request.ID
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": f.nonce, "sresp": ""})
		case "/login_v2.cgi":
			_ = r.ParseForm()
			cnonce := r.PostForm.Get("cnonce")
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%s", f.user, f.nonce, f.password, cnonce)))
			if r.PostForm.Get("login_authorization") == hex.EncodeToString(sum[:]) && cnonce != "" {
				f.logins++
				f.token = fmt.Sprintf("session-%d", f.logins)
				http.SetCookie(w, &http.Cookie{Name: "asus_s_token", Value: f.token, HttpOnly: true, Secure: true, Path: "/"})
				_ = json.NewEncoder(w).Encode(map[string]string{"asus_token": f.token})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]string{"error_status": "3"})
			}
		case "/appGet.cgi":
			if !signedIn || f.rejectNextGet {
				if f.rejectNextGet {
					f.rejectNextGet = false
					f.token = ""
				}
				_, _ = io.WriteString(w, loginRedirectBody)
				return
			}
			if r.URL.Query().Get("hook") == "get_clientlist()" {
				_, _ = io.WriteString(w, f.clients)
				return
			}
			answer := map[string]string{}
			for _, hook := range strings.Split(r.URL.Query().Get("hook"), ";") {
				key := strings.TrimSuffix(strings.TrimPrefix(hook, "nvram_char_to_ascii("), ")")
				key, _, _ = strings.Cut(key, ",")
				if !strings.HasPrefix(hook, "nvram_char_to_ascii("+key+","+key+")") {
					http.Error(w, "unexpected hook", http.StatusBadRequest)
					return
				}
				value := f.list
				if key != "dhcp_staticlist" {
					var found bool
					if value, found = f.values[key]; !found {
						http.Error(w, "unexpected key", http.StatusBadRequest)
						return
					}
				}
				answer[key] = url.QueryEscape(value)
			}
			_ = json.NewEncoder(w).Encode(answer)
		case "/applyapp.cgi":
			if !signedIn {
				_, _ = io.WriteString(w, loginRedirectBody)
				return
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			Decoded, err := url.QueryUnescape(string(raw))
			if err != nil {
				http.Error(w, "bad encoding", http.StatusBadRequest)
				return
			}
			var payload map[string]string
			if err := json.Unmarshal([]byte(Decoded), &payload); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if payload["action_mode"] != "apply" || payload["rc_service"] != "restart_dnsmasq" {
				http.Error(w, "bad apply", http.StatusBadRequest)
				return
			}
			if _, isList := payload["dhcp_staticlist"]; isList {
				if payload["dhcp_static_x"] != "1" {
					http.Error(w, "bad apply", http.StatusBadRequest)
					return
				}
				f.list = payload["dhcp_staticlist"]
			} else {
				for key := range f.values {
					if value, sent := payload[key]; sent {
						f.values[key] = value
					}
				}
				if f.dropAfterApply {
					f.dropAfterApply = false
					f.token = ""
				}
			}
			f.applies++
			_ = json.NewEncoder(w).Encode(map[string]string{"modify": "1", "run_service": "restart_dnsmasq"})
		case "/Logout.asp":
			if signedIn {
				f.logouts++
			}
			f.token = ""
			_, _ = io.WriteString(w, "<html></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fake) current() string {
	f.Lock()
	defer f.Unlock()
	return f.list
}

func (f *fake) counts() (logins, logouts, applies int) {
	f.Lock()
	defer f.Unlock()
	return f.logins, f.logouts, f.applies
}

func (f *fake) rejectNextRead() {
	f.Lock()
	defer f.Unlock()
	f.rejectNextGet = true
}

const realRouterList = "<AA:AA:AA:AA:AA:01>192.168.1.101>>phone<AA:AA:AA:AA:AA:02>192.168.1.102>>tablet<AA:AA:AA:AA:AA:03>192.168.1.103>>laptop<AA:AA:AA:AA:AA:04>192.168.1.104>>console<AA:AA:AA:AA:AA:05>192.168.1.10>>node<AA:AA:AA:AA:AA:06>192.168.1.53>>dns<AA:AA:AA:AA:AA:07>192.168.1.60>>proxy<AA:AA:AA:AA:AA:08>192.168.1.75>>media<AA:AA:AA:AA:AA:09>192.168.1.80>>games<AA:AA:AA:AA:AA:0A>192.168.1.88>>site<AA:AA:AA:AA:AA:0B>192.168.1.90>>app<AA:AA:AA:AA:AA:0C>192.168.1.105>>desktop"

func TestReplaceMakesTheRouterMatchAndTakesOutWhatIsNotDeclared(t *testing.T) {
	f := newFake(t, "<AA:AA:AA:AA:AA:01>192.168.1.101>>old<AA:AA:AA:AA:AA:09>192.168.1.109>>stale")
	want := []Reservation{
		{Name: "tapo-1", MAC: "AA:AA:AA:AA:AA:02", IP: "192.168.1.160"},
		{Name: "new", MAC: "AA:AA:AA:AA:AA:01", IP: "192.168.1.101"},
	}
	r := New(f.URL, "admin", "secret")
	if err := r.Replace(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	got, err := parse(f.current())
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b Reservation) int { return strings.Compare(a.MAC, b.MAC) })
	if len(got) != 2 || got[0].Name != "new" || got[1].IP != "192.168.1.160" || got[1].DNS != "" {
		t.Fatalf("the router holds %v", got)
	}
	logins, logouts, applies := f.counts()
	if logins != 1 || logouts != 1 || applies != 1 {
		t.Fatalf("logins=%d logouts=%d applies=%d", logins, logouts, applies)
	}
}

func TestReplaceReconcilesTheDeclaredListAndRemovesStaleEntries(t *testing.T) {
	f := newFake(t, realRouterList)
	want := []Reservation{
		{Name: "phone", MAC: "AA:AA:AA:AA:AA:01", IP: "192.168.1.101"},
		{Name: "tablet", MAC: "AA:AA:AA:AA:AA:02", IP: "192.168.1.102"},
		{Name: "laptop", MAC: "AA:AA:AA:AA:AA:03", IP: "192.168.1.103"},
		{Name: "game-console", MAC: "AA:AA:AA:AA:AA:04", IP: "192.168.1.104"},
		{Name: "desktop", MAC: "AA:AA:AA:AA:AA:0C", IP: "192.168.1.105"},
	}
	if err := New(f.URL, "admin", "secret").Replace(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	got, err := parse(f.current())
	if err != nil {
		t.Fatal(err)
	}
	order := func(a, b Reservation) int { return strings.Compare(a.MAC, b.MAC) }
	slices.SortFunc(got, order)
	slices.SortFunc(want, order)
	if !slices.Equal(got, want) {
		t.Fatalf("the router holds %v", got)
	}
}

func TestReplaceKeepsADeclaredDNS(t *testing.T) {
	f := newFake(t, "")
	want := []Reservation{{Name: "tapo-1", MAC: "AA:AA:AA:AA:AA:02", IP: "192.168.1.160", DNS: "192.168.1.53"}}
	if err := New(f.URL, "admin", "secret").Replace(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	got, err := parse(f.current())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].DNS != "192.168.1.53" || got[0].Name != "tapo-1" {
		t.Fatalf("the router holds %v", got)
	}
}

func TestAWrongPasswordReadsNothing(t *testing.T) {
	f := newFake(t, "")
	if _, err := New(f.URL, "admin", "wrong").Reservations(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("got %v", err)
	}
}

func TestAnUnreachableRouterIsAnError(t *testing.T) {
	f := newFake(t, "")
	f.Close()
	if _, err := New(f.URL, "admin", "secret").Reservations(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestListReadsTheRouterEncodingAndLogsOut(t *testing.T) {
	f := newFake(t, realRouterList)
	got, err := New(f.URL, "admin", "secret").Reservations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 12 || got[0].MAC != "AA:AA:AA:AA:AA:01" || got[3].Name != "console" || render(got) != realRouterList {
		t.Fatalf("got %v", got)
	}
	_, logouts, _ := f.counts()
	if logouts != 1 {
		t.Fatalf("logouts=%d", logouts)
	}
}

func TestAnExpiredSessionSignsInAgain(t *testing.T) {
	f := newFake(t, "<AA:AA:AA:AA:AA:01>192.168.1.101>>old")
	f.rejectNextRead()
	r := New(f.URL, "admin", "secret")
	got, err := r.Reservations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "old" {
		t.Fatalf("got %v", got)
	}
	logins, _, _ := f.counts()
	if logins != 2 {
		t.Fatalf("logins=%d", logins)
	}
}

func TestParseKeepsTheOldFormatWithoutNames(t *testing.T) {
	got, err := parse("<aa:bb:cc:dd:ee:ff>192.168.1.101>")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].MAC != "AA:BB:CC:DD:EE:FF" || got[0].Name != "" || got[0].DNS != "" {
		t.Fatalf("got %v", got)
	}
}

func TestParseRefusesAnUnreadableList(t *testing.T) {
	if _, err := parse("<not-a-mac>192.168.1.101>>x"); err == nil {
		t.Fatal("expected a malformed MAC to fail")
	}
	if _, err := parse("garbage"); err == nil {
		t.Fatal("expected a malformed record to fail")
	}
}

func TestValidateRefusesWhatTheRouterWouldRefuse(t *testing.T) {
	network := netip.MustParsePrefix("192.168.1.0/24")
	good := Reservation{Name: "ok", MAC: "AA:AA:AA:AA:AA:01", IP: "192.168.1.160"}
	if p := Validate(network, []Reservation{good}); len(p) != 0 {
		t.Fatalf("got %v", p)
	}
	if p := Validate(network, []Reservation{{Name: "ok_name", MAC: good.MAC, IP: "192.168.1.10", DNS: "192.168.1.53"}}); len(p) != 0 {
		t.Fatalf("got %v", p)
	}
	for _, bad := range []Reservation{
		{"x", "AA:AA:AA:AA:AA:02", "192.168.1.161", ""},
		{"ok", "aa:aa:aa:aa:aa:02", "192.168.1.161", ""},
		{"two words", "AA:AA:AA:AA:AA:02", "192.168.1.161", ""},
		{"ok", "AA:AA:AA:AA:00:02", "192.168.51.161", ""},
		{"ok", "AA:AA:AA:AA:00:02", "192.168.1.0", ""},
		{"ok", "AA:AA:AA:AA:00:02", "192.168.1.255", ""},
		{"ok", "AA:AA:AA:AA:00:02", "not-an-ip", ""},
		{"ok", "AA:AA:AA:AA:00:02", "192.168.1.161", "not-a-dns"},
		{"ok", "AA:AA:AA:AA:AA:01", "192.168.1.161", ""},
		{"ok", "AA:AA:AA:AA:00:02", "192.168.1.160", ""},
	} {
		if p := Validate(network, []Reservation{good, bad}); len(p) != 1 {
			t.Fatalf("%v: got %v", bad, p)
		}
	}
	var many []Reservation
	for i := 0; i < 65; i++ {
		many = append(many, Reservation{
			Name: fmt.Sprintf("device-%d", i),
			MAC:  fmt.Sprintf("AA:BB:CC:00:00:%02X", i),
			IP:   fmt.Sprintf("192.168.1.%d", 10+i),
		})
	}
	if p := Validate(network, many); len(p) != 1 || !strings.Contains(p[0], "at most 64") {
		t.Fatalf("got %v", p)
	}
}

func TestSettingsAreReadFromTheRouter(t *testing.T) {
	f := newFake(t, "")
	got, err := New(f.URL, "admin", "secret").Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{Enabled: true, Start: "192.168.50.100", End: "192.168.50.254", Lease: 86400, Domain: "home.arpa",
		Gateway: "192.168.50.1", DNS1: "192.168.50.53"}
	if got != want {
		t.Fatalf("got %+v", got)
	}
}

func TestSetSettingsChangesOnlyWhatIsDeclaredAndReadsItBack(t *testing.T) {
	f := newFake(t, "<AA:AA:AA:AA:AA:01>192.168.50.101>>phone")
	want := Settings{Enabled: true, Start: "192.168.50.200", End: "192.168.50.254", Lease: 3600, Domain: "home.arpa",
		Gateway: "192.168.50.1", DNS1: "192.168.50.53", DNS2: "1.1.1.1", AdvertiseRouterDNS: true}
	if err := New(f.URL, "admin", "secret").SetSettings(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	f.Lock()
	defer f.Unlock()
	if f.values["dhcp_start"] != "192.168.50.200" || f.values["dhcp_dns2_x"] != "1.1.1.1" || f.values["dhcpd_dns_router"] != "1" || f.values["dhcp_lease"] != "3600" {
		t.Fatalf("the router holds %v", f.values)
	}
	if f.list != "<AA:AA:AA:AA:AA:01>192.168.50.101>>phone" {
		t.Fatalf("the reservations changed: %q", f.list)
	}
}

func TestValidateSettingsRefusesWhatTheRouterWouldRefuse(t *testing.T) {
	prefix := netip.MustParsePrefix("192.168.50.0/24")
	good := Settings{Enabled: true, Start: "192.168.50.200", End: "192.168.50.254", Lease: 86400, Domain: "home.arpa",
		Gateway: "192.168.50.1", DNS1: "192.168.50.53"}
	if p := ValidateSettings(prefix, good); len(p) != 0 {
		t.Fatalf("got %v", p)
	}
	for name, bad := range map[string]Settings{
		"pool outside the subnet": {Enabled: true, Start: "192.168.51.200", End: "192.168.50.254", Lease: 86400, Gateway: "192.168.50.1", DNS1: "192.168.50.53"},
		"pool reversed":           {Enabled: true, Start: "192.168.50.254", End: "192.168.50.200", Lease: 86400, Gateway: "192.168.50.1", DNS1: "192.168.50.53"},
		"broadcast in the pool":   {Enabled: true, Start: "192.168.50.200", End: "192.168.50.255", Lease: 86400, Gateway: "192.168.50.1", DNS1: "192.168.50.53"},
		"lease too short":         {Enabled: true, Start: "192.168.50.200", End: "192.168.50.254", Lease: 60, Gateway: "192.168.50.1", DNS1: "192.168.50.53"},
		"no dns":                  {Enabled: true, Start: "192.168.50.200", End: "192.168.50.254", Lease: 86400, Gateway: "192.168.50.1"},
		"bad dns":                 {Enabled: true, Start: "192.168.50.200", End: "192.168.50.254", Lease: 86400, Gateway: "192.168.50.1", DNS1: "dns"},
		"bad domain":              {Enabled: true, Start: "192.168.50.200", End: "192.168.50.254", Lease: 86400, Gateway: "192.168.50.1", DNS1: "192.168.50.53", Domain: "bad domain"},
	} {
		if p := ValidateSettings(prefix, bad); len(p) == 0 {
			t.Fatalf("%s: expected a problem", name)
		}
	}
}

func TestSetSettingsSignsInAgainWhenTheRouterEndsTheSessionAfterTheApply(t *testing.T) {
	f := newFake(t, "")
	f.dropAfterApply = true
	want := Settings{Enabled: true, Start: "192.168.50.200", End: "192.168.50.254", Lease: 3600, Domain: "home.arpa",
		Gateway: "192.168.50.1", DNS1: "192.168.50.53"}
	if err := New(f.URL, "admin", "secret").SetSettings(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	if logins, _, _ := f.counts(); logins != 2 {
		t.Fatalf("expected a second sign-in, got %d", logins)
	}
}

func TestRemovalsListsOnlyWhatIsNoLongerDeclared(t *testing.T) {
	live := []Reservation{{Name: "a", MAC: "AA:AA:AA:AA:AA:01"}, {Name: "b", MAC: "AA:AA:AA:AA:AA:02"}, {MAC: "AA:AA:AA:AA:AA:03"}}
	want := []Reservation{{Name: "renamed", MAC: "AA:AA:AA:AA:AA:01"}}
	gone := Removals(live, want)
	if len(gone) != 2 || gone[0].Name != "b" {
		t.Fatalf("got %v", gone)
	}
	if text := Describe(gone); !strings.Contains(text, "b (AA:AA:AA:AA:AA:02") || !strings.Contains(text, "unnamed") {
		t.Fatalf("got %q", text)
	}
}

func TestPinAcceptsTheRoutersCertificateAndRefusesAnother(t *testing.T) {
	f := newFake(t, "")
	sum := sha256.Sum256(f.Certificate().Raw)
	device := New(f.URL, "admin", "secret")
	device.Pin(fmt.Sprintf("%X", sum[:]))
	if err := device.WithSession(context.Background(), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	other := New(f.URL, "admin", "secret")
	other.Pin(strings.Repeat("00", 32))
	err := other.WithSession(context.Background(), func() error { return nil })
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("expected a pin refusal, got %v", err)
	}
}

func TestClientsAreReadAndDecoded(t *testing.T) {
	f := newFake(t, "")
	f.clients = `{"get_clientlist":{"3E:B6:2A:4D:CD:F9":{"ip":"192.168.50.206","name":"Watch","nickName":"","vendor":"","isOnline":"0","isWL":"1"},` +
		`"BC:24:11:57:9A:88":{"ip":"192.168.50.88","name":"Proxmox Server Solutions GmbH","nickName":"","vendor":"Proxmox Server Solutions GmbH","isOnline":"1","isWL":"0"},` +
		`"maclist":["3E:B6:2A:4D:CD:F9"],"ClientAPILevel":"1"}}`
	got, err := New(f.URL, "admin", "secret").Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].MAC != "3E:B6:2A:4D:CD:F9" || got[0].Online || got[0].Wired || !got[1].Wired {
		t.Fatalf("got %+v", got)
	}
	watch := Decode(got[0].MAC, got[0].Vendor, got[0].Hostname)
	if !watch.Private || watch.Kind != "watch" || watch.Section != "personal" {
		t.Fatalf("got %+v", watch)
	}
	if name := SuggestName(got[0].MAC, got[0].Vendor, got[0].Hostname); name != "watch-cdf9" {
		t.Fatalf("got %q", name)
	}
}

func TestACapturedClientListIsReadAndDecoded(t *testing.T) {
	capture, err := os.ReadFile("testdata/get_clientlist.json")
	if err != nil {
		t.Fatal(err)
	}
	f := newFake(t, "")
	f.clients = string(capture)
	got, err := New(f.URL, "admin", "secret").Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8 {
		t.Fatalf("the capture holds eight devices and the maclist and API level keys, got %d: %+v", len(got), got)
	}
	byMAC := map[string]Client{}
	for _, c := range got {
		byMAC[c.MAC] = c
	}
	tapo := byMAC["98:03:8E:00:00:03"]
	if tapo.IP != "192.168.50.203" || tapo.Nickname != "Tapo D100C" || !tapo.Online || tapo.Wired {
		t.Fatalf("got %+v", tapo)
	}
	if kind := Decode(tapo.MAC, tapo.Vendor, tapo.Nickname).Kind; kind != "smart-home" {
		t.Fatalf("got %q", kind)
	}
	if ipad := byMAC["46:D1:F5:00:00:05"]; !Decode(ipad.MAC, ipad.Vendor, ipad.Hostname).Private {
		t.Fatalf("a locally administered MAC must read as private: %+v", ipad)
	}
	if node := byMAC["BC:24:11:00:00:01"]; !node.Wired {
		t.Fatalf("got %+v", node)
	}
}

func TestDecode(t *testing.T) {
	cases := []struct {
		mac, vendor, name, kind, section string
		private                          bool
	}{
		{"6A:89:7F:55:32:52", "Apple, Inc.", "iPhone", "phone", "personal", true},
		{"5C:9B:A6:86:12:F4", "Apple, Inc.", "Eduardos-MBP", "computer", "personal", false},
		{"C8:4A:A0:78:07:95", "Sony Interactive Entertainment Inc.", "", "console", "media", false},
		{"38:C6:CE:54:80:65", "Nintendo Co.,Ltd", "Nintendo Co  Ltd", "console", "media", false},
		{"BC:24:11:57:9A:88", "Proxmox Server Solutions GmbH", "", "guest", "", false},
		{"F8:5B:1B:1D:43:70", "Espressif Inc.", "espressif", "smart-home", "", false},
		{"74:29:59:D6:D3:7E", "Apple, Inc.", "Unnamed", "apple", "", false},
		{"BA:7E:9E:3B:FD:0C", "", "", "unknown", "", true},
	}
	for _, c := range cases {
		got := Decode(c.mac, c.vendor, c.name)
		if got.Kind != c.kind || got.Section != c.section || got.Private != c.private {
			t.Errorf("%s: got %+v", c.mac, got)
		}
	}
	if name := SuggestName("BA:7E:9E:3B:FD:0C", "", ""); name != "device-fd0c" {
		t.Errorf("got %q", name)
	}
}

func TestRemovingListsWhatTheRouterHoldsAndTheListDropsBelowTheRouterList(t *testing.T) {
	f := newFake(t, "<AA:AA:AA:AA:AA:01>192.168.50.101>>one<AA:AA:AA:AA:AA:02>192.168.50.102>>two")
	want := []Reservation{{Name: "one", MAC: "AA:AA:AA:AA:AA:01", IP: "192.168.50.101"}}
	gone, err := New(f.URL, "admin", "secret").Removing(context.Background(), want)
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 1 || gone[0].Name != "two" || !strings.Contains(Describe(gone), "two (AA:AA:AA:AA:AA:02") {
		t.Fatalf("got %v", gone)
	}
}
