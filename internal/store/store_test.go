package store

import (
	"path/filepath"
	"testing"
)

func TestLogin(t *testing.T) {
	d := Data{Domains: []Domain{
		{Name: "example.com", Username: "zone", Password: "zone-pass"},
		{Name: "lab.example.com", Username: "lab", Password: "lab-pass"},
	}}
	cases := []struct {
		host                       Host
		user, pass, source, domain string
	}{
		// The domain itself and its subdomains use the domain login.
		{Host{Hostname: "example.com"}, "zone", "zone-pass", LoginDomain, "example.com"},
		{Host{Hostname: "vpn.example.com"}, "zone", "zone-pass", LoginDomain, "example.com"},
		// The most specific domain wins.
		{Host{Hostname: "nas.lab.example.com"}, "lab", "lab-pass", LoginDomain, "lab.example.com"},
		// A suffix that is not a label boundary does not match.
		{Host{Hostname: "notexample.com"}, "", "", LoginNone, ""},
		// The host's own login wins, field by field.
		{Host{Hostname: "a.example.com", Username: "own", Password: "own-pass"}, "own", "own-pass", LoginHost, "example.com"},
		{Host{Hostname: "a.example.com", Username: "own"}, "own", "zone-pass", LoginDomain, "example.com"},
		// No domain and no own login.
		{Host{Hostname: "home.other.org"}, "", "", LoginNone, ""},
		{Host{Hostname: "home.other.org", Username: "u", Password: "p"}, "u", "p", LoginHost, ""},
	}
	for _, c := range cases {
		user, pass, source, domain := d.Login(c.host)
		if user != c.user || pass != c.pass || source != c.source || domain != c.domain {
			t.Errorf("Login(%+v) = %q %q %q %q, want %q %q %q %q", c.host, user, pass, source, domain, c.user, c.pass, c.source, c.domain)
		}
	}
}

func TestStoreSavesAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(func(d *Data) error {
		d.Domains = append(d.Domains, Domain{Name: "example.com", Username: "u", Password: "p"})
		d.Hosts = append(d.Hosts, Host{ID: "a", Hostname: "vpn.example.com", Enabled: true})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d := again.Snapshot()
	if len(d.Domains) != 1 || len(d.Hosts) != 1 || d.Settings.IntervalSeconds != DefaultIntervalSeconds {
		t.Fatalf("reloaded %+v", d)
	}
}
