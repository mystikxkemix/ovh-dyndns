package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/mystikxkemix/ovh-dyndns/internal/ovh"
	"github.com/mystikxkemix/ovh-dyndns/internal/store"
	"github.com/mystikxkemix/ovh-dyndns/internal/syncer"
)

type fixedIP struct{}

func (fixedIP) Lookup(context.Context, []string) (string, string, error) {
	return "203.0.113.7", "fake", nil
}

type okOVH struct{}

func (okOVH) Update(_ context.Context, _, ip, _, _ string) ovh.Result {
	return ovh.Result{Code: "good", Message: "good " + ip, OK: true}
}

func newServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	sy := syncer.New(st, fixedIP{}, okOVH{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer((&Server{Store: st, Syncer: sy, Token: token, Version: "test"}).Handler())
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, srv *httptest.Server, method, path, body, token string) (int, map[string]any, []any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var obj map[string]any
	var arr []any
	if len(raw) > 0 && raw[0] == '[' {
		_ = json.Unmarshal(raw, &arr)
	} else {
		_ = json.Unmarshal(raw, &obj)
	}
	return resp.StatusCode, obj, arr
}

func TestHostLifecycle(t *testing.T) {
	srv := newServer(t, "")

	code, h, _ := do(t, srv, "POST", "/api/hosts", `{"hostname":" Home.Example.com. ","username":"own","password":"secret"}`, "")
	if code != 201 || h["hostname"] != "home.example.com" || h["loginSource"] != "host" || h["state"] != "pending" {
		t.Fatalf("create: %d %v", code, h)
	}
	if _, leaked := h["password"]; leaked {
		t.Fatal("password returned by the API")
	}
	id := h["id"].(string)

	if code, _, _ := do(t, srv, "POST", "/api/hosts", `{"hostname":"home.example.com"}`, ""); code != 409 {
		t.Errorf("duplicate: %d", code)
	}
	if code, _, _ := do(t, srv, "POST", "/api/hosts", `{"hostname":"localhost"}`, ""); code != 400 {
		t.Errorf("bad hostname: %d", code)
	}
	if code, _, _ := do(t, srv, "POST", "/api/hosts", `{"hostname":"a.example.com","extra":1}`, ""); code != 400 {
		t.Errorf("unknown field: %d", code)
	}

	code, rep, _ := do(t, srv, "POST", "/api/sync", "", "")
	if code != 200 || rep["publicIp"] != "203.0.113.7" {
		t.Fatalf("sync: %d %v", code, rep)
	}
	_, h, _ = do(t, srv, "GET", "/api/hosts/"+id, "", "")
	if h["state"] != "ok" || h["lastIp"] != "203.0.113.7" {
		t.Errorf("after sync: %v", h)
	}

	code, h, _ = do(t, srv, "PATCH", "/api/hosts/"+id, `{"enabled":false}`, "")
	if code != 200 || h["state"] != "disabled" {
		t.Errorf("disable: %d %v", code, h)
	}
	_, st, _ := do(t, srv, "GET", "/api/status", "", "")
	if counts := st["hosts"].(map[string]any); counts["total"] != 1.0 || counts["disabled"] != 1.0 {
		t.Errorf("status counts: %v", counts)
	}

	if code, _, _ := do(t, srv, "DELETE", "/api/hosts/"+id, "", ""); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _, _ := do(t, srv, "GET", "/api/hosts/"+id, "", ""); code != 404 {
		t.Errorf("get deleted: %d", code)
	}
}

func TestDomainLogin(t *testing.T) {
	srv := newServer(t, "")
	// A host without any login cannot be sent: it is blocked, OVH is not called.
	_, h, _ := do(t, srv, "POST", "/api/hosts", `{"hostname":"vpn.example.com"}`, "")
	id := h["id"].(string)
	do(t, srv, "POST", "/api/sync", "", "")
	_, h, _ = do(t, srv, "GET", "/api/hosts/"+id, "", "")
	if h["state"] != "blocked" || h["lastResult"] != "nologin" || h["loginSource"] != "none" {
		t.Fatalf("no login: %v", h)
	}

	if code, _, _ := do(t, srv, "PUT", "/api/domains/example.com", `{"username":"zone"}`, ""); code != 400 {
		t.Errorf("new domain without password: %d", code)
	}
	code, dom, _ := do(t, srv, "PUT", "/api/domains/Example.COM", `{"username":"zone","password":"p"}`, "")
	if code != 201 || dom["name"] != "example.com" || dom["hasPassword"] != true || dom["hosts"] != 1.0 {
		t.Fatalf("create domain: %d %v", code, dom)
	}
	if _, leaked := dom["password"]; leaked {
		t.Fatal("domain password returned")
	}
	// The domain login unblocks the host.
	_, h, _ = do(t, srv, "GET", "/api/hosts/"+id, "", "")
	if h["blocked"] != false || h["loginSource"] != "domain" || h["domain"] != "example.com" || h["username"] != "zone" {
		t.Fatalf("after domain: %v", h)
	}
	// Changing only the username keeps the password.
	code, dom, _ = do(t, srv, "PUT", "/api/domains/example.com", `{"username":"zone2"}`, "")
	if code != 200 || dom["username"] != "zone2" || dom["hasPassword"] != true {
		t.Fatalf("update domain: %d %v", code, dom)
	}
	_, list, _ := do(t, srv, "GET", "/api/domains", "", "")
	_, _, arr := do(t, srv, "GET", "/api/domains", "", "")
	if list != nil || len(arr) != 1 {
		t.Fatalf("list domains: %v", arr)
	}
	if code, _, _ := do(t, srv, "DELETE", "/api/domains/example.com", "", ""); code != 204 {
		t.Errorf("delete domain: %d", code)
	}
	if code, _, _ := do(t, srv, "DELETE", "/api/domains/example.com", "", ""); code != 404 {
		t.Errorf("delete missing domain: %d", code)
	}
}

func TestSettings(t *testing.T) {
	srv := newServer(t, "")
	code, s, _ := do(t, srv, "PATCH", "/api/settings", `{"intervalSeconds":120}`, "")
	if code != 200 || s["intervalSeconds"] != 120.0 {
		t.Fatalf("patch: %d %v", code, s)
	}
	if code, _, _ := do(t, srv, "PATCH", "/api/settings", `{"intervalSeconds":5}`, ""); code != 400 {
		t.Errorf("small interval: %d", code)
	}
	if code, _, _ := do(t, srv, "PATCH", "/api/settings", `{"ipSources":["ftp://x"]}`, ""); code != 400 {
		t.Errorf("bad source: %d", code)
	}
}

func TestToken(t *testing.T) {
	srv := newServer(t, "s3cret")
	if code, _, _ := do(t, srv, "GET", "/api/hosts", "", ""); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, _, _ := do(t, srv, "GET", "/api/hosts", "", "wrong"); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
	if code, _, _ := do(t, srv, "GET", "/api/hosts", "", "s3cret"); code != 200 {
		t.Errorf("good token: %d", code)
	}
	for _, public := range []string{"/healthz", "/openapi.json", "/"} {
		resp, err := http.Get(srv.URL + public)
		if err != nil || resp.StatusCode != 200 {
			t.Errorf("%s should be public: %v %v", public, resp.StatusCode, err)
		}
	}
}

// TestSpecMatchesRoutes keeps openapi.json in sync with the handlers.
func TestSpecMatchesRoutes(t *testing.T) {
	srv := newServer(t, "")
	code, spec, _ := do(t, srv, "GET", "/openapi.json", "", "")
	if code != 200 || spec["openapi"] != "3.1.0" {
		t.Fatalf("spec: %d", code)
	}
	if servers := spec["servers"].([]any); servers[0].(map[string]any)["url"] != srv.URL {
		t.Errorf("servers = %v, want %s", servers, srv.URL)
	}

	var got []string
	ids := map[string]bool{}
	for path, item := range spec["paths"].(map[string]any) {
		for method, op := range item.(map[string]any) {
			if method == "parameters" {
				continue
			}
			got = append(got, strings.ToUpper(method)+" "+path)
			id, _ := op.(map[string]any)["operationId"].(string)
			if id == "" || ids[id] {
				t.Errorf("%s %s: missing or duplicate operationId %q", method, path, id)
			}
			ids[id] = true
		}
	}
	want := []string{
		"GET /healthz", "GET /api/status", "GET /api/settings", "PATCH /api/settings",
		"GET /api/domains", "PUT /api/domains/{name}", "DELETE /api/domains/{name}",
		"GET /api/hosts", "POST /api/hosts", "GET /api/hosts/{id}", "PATCH /api/hosts/{id}",
		"DELETE /api/hosts/{id}", "POST /api/hosts/{id}/sync", "POST /api/sync", "GET /api/events",
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("spec operations:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Every documented operation answers with something other than the 404 fallback.
	for _, op := range want {
		method, path, _ := strings.Cut(op, " ")
		path = strings.ReplaceAll(path, "{id}", "missing")
		path = strings.ReplaceAll(path, "{name}", "missing.example.com")
		body := ""
		if method == "POST" || method == "PATCH" || method == "PUT" {
			body = "{}"
		}
		code, obj, _ := do(t, srv, method, path, body, "")
		if code == 404 && obj["error"] == "no such endpoint, see /openapi.json" || code == 405 {
			t.Errorf("%s is documented but not routed (%d)", op, code)
		}
	}
}
