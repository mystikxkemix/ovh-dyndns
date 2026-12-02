package ovh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		status    int
		body      string
		code      string
		ok, perma bool
	}{
		{200, "good 203.0.113.7", "good", true, false},
		{200, "nochg 203.0.113.7\n", "nochg", true, false},
		{401, "", "badauth", false, true},
		{200, "badauth", "badauth", false, true},
		{200, "nohost", "nohost", false, true},
		{200, "notfqdn", "notfqdn", false, true},
		{200, "abuse", "abuse", false, true},
		{200, "911", "911", false, false},
		{200, "dnserr", "dnserr", false, false},
		{503, "busy", "error", false, false},
		{404, "not found", "error", false, true},
		{200, "<html>", "error", false, false},
	}
	for _, c := range cases {
		r := Parse(c.status, c.body)
		if r.Code != c.code || r.OK != c.ok || r.Permanent != c.perma {
			t.Errorf("Parse(%d, %q) = %+v, want code=%s ok=%v permanent=%v", c.status, c.body, r, c.code, c.ok, c.perma)
		}
	}
}

func TestUpdateSendsDynDNSRequest(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_, _ = w.Write([]byte("good 203.0.113.7"))
	}))
	defer srv.Close()

	res := New(srv.URL+"/nic/update", "test/1").Update(context.Background(), "home.example.com", "203.0.113.7", "user", "pass")
	if !res.OK || res.Code != "good" {
		t.Fatalf("result = %+v", res)
	}
	q := got.URL.Query()
	if got.URL.Path != "/nic/update" || q.Get("system") != "dyndns" || q.Get("hostname") != "home.example.com" || q.Get("myip") != "203.0.113.7" {
		t.Errorf("request = %s", got.URL)
	}
	if u, p, ok := got.BasicAuth(); !ok || u != "user" || p != "pass" {
		t.Errorf("basic auth = %q %q %v", u, p, ok)
	}
	if got.UserAgent() != "test/1" {
		t.Errorf("user agent = %q", got.UserAgent())
	}
}
