package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type Client struct {
	MAC, IP, Hostname, Nickname, Vendor string
	Online, Wired                       bool
}

func text(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprintf("%g", v)
	}
	return ""
}

func parseClients(body string) ([]Client, error) {
	var answer struct {
		List map[string]json.RawMessage `json:"get_clientlist"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, fmt.Errorf("the router's client list was not JSON: %w", err)
	}
	if len(answer.List) == 0 {
		return nil, errSessionExpired
	}
	var clients []Client
	for key, raw := range answer.List {
		if !macPattern.MatchString(strings.ToUpper(key)) {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, fmt.Errorf("the router's entry for %s was unreadable: %w", key, err)
		}
		clients = append(clients, Client{
			MAC: strings.ToUpper(key), IP: text(fields["ip"]), Hostname: text(fields["name"]), Nickname: text(fields["nickName"]),
			Vendor: text(fields["vendor"]), Online: text(fields["isOnline"]) == "1", Wired: text(fields["isWL"]) == "0",
		})
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].MAC < clients[j].MAC })
	return clients, nil
}

func (r *Router) Clients(ctx context.Context) ([]Client, error) {
	var clients []Client
	err := r.WithSession(ctx, func() error {
		body, err := r.send(ctx, http.MethodGet, "/appGet.cgi?"+url.Values{"hook": {"get_clientlist()"}}.Encode(), nil, "", "/Advanced_DHCP_Content.asp")
		if err != nil {
			return err
		}
		if loginRedirect(body) {
			return errSessionExpired
		}
		clients, err = parseClients(body)
		return err
	})
	return clients, err
}
