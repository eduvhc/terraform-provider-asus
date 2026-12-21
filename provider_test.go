package main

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
	"slices"
	"strings"
	"sync"
	"testing"
)

const loginRedirectBody = `<HTML><HEAD><script>window.top.location.href='/Main_Login.asp';</script></HEAD></HTML>`

type fake struct {
	*httptest.Server
	sync.Mutex
	list          string
	nonce         string
	token         string
	logins        int
	logouts       int
	applies       int
	rejectNextGet bool
	user          string
	password      string
}

func newFake(t *testing.T, list string) *fake {
	f := &fake{list: list, user: "admin", password: "secret"}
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
			if r.URL.Query().Get("hook") != "nvram_char_to_ascii(dhcp_staticlist,dhcp_staticlist)" {
				http.Error(w, "unexpected hook", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"dhcp_staticlist": url.QueryEscape(f.list)})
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
			decoded, err := url.QueryUnescape(string(raw))
			if err != nil {
				http.Error(w, "bad encoding", http.StatusBadRequest)
				return
			}
			var payload map[string]string
			if err := json.Unmarshal([]byte(decoded), &payload); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if payload["action_mode"] != "apply" || payload["dhcp_static_x"] != "1" || payload["rc_service"] != "restart_dnsmasq" {
				http.Error(w, "bad apply", http.StatusBadRequest)
				return
			}
			f.list = payload["dhcp_staticlist"]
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
	want := []reservation{
		{Name: "tapo-1", MAC: "AA:AA:AA:AA:AA:02", IP: "192.168.1.160"},
		{Name: "new", MAC: "AA:AA:AA:AA:AA:01", IP: "192.168.1.101"},
	}
	r := newRouter(f.URL, "admin", "secret")
	if err := r.replace(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	got, err := parse(f.current())
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b reservation) int { return strings.Compare(a.MAC, b.MAC) })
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
	want := []reservation{
		{Name: "phone", MAC: "AA:AA:AA:AA:AA:01", IP: "192.168.1.101"},
		{Name: "tablet", MAC: "AA:AA:AA:AA:AA:02", IP: "192.168.1.102"},
		{Name: "laptop", MAC: "AA:AA:AA:AA:AA:03", IP: "192.168.1.103"},
		{Name: "game-console", MAC: "AA:AA:AA:AA:AA:04", IP: "192.168.1.104"},
		{Name: "desktop", MAC: "AA:AA:AA:AA:AA:0C", IP: "192.168.1.105"},
	}
	if err := newRouter(f.URL, "admin", "secret").replace(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	got, err := parse(f.current())
	if err != nil {
		t.Fatal(err)
	}
	order := func(a, b reservation) int { return strings.Compare(a.MAC, b.MAC) }
	slices.SortFunc(got, order)
	slices.SortFunc(want, order)
	if !slices.Equal(got, want) {
		t.Fatalf("the router holds %v", got)
	}
}

func TestReplaceKeepsADeclaredDNS(t *testing.T) {
	f := newFake(t, "")
	want := []reservation{{Name: "tapo-1", MAC: "AA:AA:AA:AA:AA:02", IP: "192.168.1.160", DNS: "192.168.1.53"}}
	if err := newRouter(f.URL, "admin", "secret").replace(context.Background(), want); err != nil {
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
	if _, err := newRouter(f.URL, "admin", "wrong").list(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("got %v", err)
	}
}

func TestAnUnreachableRouterIsAnError(t *testing.T) {
	f := newFake(t, "")
	f.Close()
	if _, err := newRouter(f.URL, "admin", "secret").list(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestListReadsTheRouterEncodingAndLogsOut(t *testing.T) {
	f := newFake(t, realRouterList)
	got, err := newRouter(f.URL, "admin", "secret").list(context.Background())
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
	r := newRouter(f.URL, "admin", "secret")
	got, err := r.list(context.Background())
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
	if modelOf(got).Reservations["unnamed-aabbccddeeff"].IP.ValueString() != "192.168.1.101" {
		t.Fatal("a reservation without a name must appear so that a plan removes it")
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
	good := reservation{Name: "ok", MAC: "AA:AA:AA:AA:AA:01", IP: "192.168.1.160"}
	if p := validate(network, []reservation{good}); len(p) != 0 {
		t.Fatalf("got %v", p)
	}
	if p := validate(network, []reservation{{Name: "ok_name", MAC: good.MAC, IP: "192.168.1.10", DNS: "192.168.1.53"}}); len(p) != 0 {
		t.Fatalf("got %v", p)
	}
	for _, bad := range []reservation{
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
		if p := validate(network, []reservation{good, bad}); len(p) != 1 {
			t.Fatalf("%v: got %v", bad, p)
		}
	}
	var many []reservation
	for i := 0; i < 65; i++ {
		many = append(many, reservation{
			Name: fmt.Sprintf("device-%d", i),
			MAC:  fmt.Sprintf("AA:BB:CC:00:00:%02X", i),
			IP:   fmt.Sprintf("192.168.1.%d", 10+i),
		})
	}
	if p := validate(network, many); len(p) != 1 || !strings.Contains(p[0], "at most 64") {
		t.Fatalf("got %v", p)
	}
}
