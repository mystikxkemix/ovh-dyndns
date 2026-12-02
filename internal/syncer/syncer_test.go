package syncer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/mystikxkemix/ovh-dyndns/internal/ovh"
	"github.com/mystikxkemix/ovh-dyndns/internal/store"
)

type fakeIP struct {
	ip  string
	err error
}

func (f *fakeIP) Lookup(context.Context, []string) (string, string, error) {
	return f.ip, "fake", f.err
}

type call struct{ host, ip, user, pass string }

type fakeOVH struct {
	calls  []call
	answer map[string]ovh.Result // by hostname; default "good"
}

func (f *fakeOVH) Update(_ context.Context, host, ip, user, pass string) ovh.Result {
	f.calls = append(f.calls, call{host, ip, user, pass})
	if r, ok := f.answer[host]; ok {
		return r
	}
	return ovh.Result{Code: "good", Message: "good " + ip, OK: true}
}

func setup(t *testing.T, hosts ...store.Host) (*Syncer, *store.Store, *fakeIP, *fakeOVH) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(func(d *store.Data) error {
		d.Domains = []store.Domain{{Name: "example.com", Username: "zone-user", Password: "zone-pass"}}
		d.Hosts = hosts
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ip, o := &fakeIP{ip: "203.0.113.7"}, &fakeOVH{answer: map[string]ovh.Result{}}
	return New(st, ip, o, slog.New(slog.NewTextHandler(io.Discard, nil))), st, ip, o
}

func TestSyncSendsOnlyWhenIPChanges(t *testing.T) {
	s, st, ip, o := setup(t,
		store.Host{ID: "a", Hostname: "a.example.com", Enabled: true},
		store.Host{ID: "b", Hostname: "b.example.com", Enabled: true, Username: "own", Password: "secret"},
		store.Host{ID: "c", Hostname: "c.example.com", Enabled: false},
	)
	ctx := context.Background()

	r := s.Sync(ctx, "", false)
	if r.PublicIP != "203.0.113.7" || len(o.calls) != 2 {
		t.Fatalf("first sync: report %+v, calls %+v", r, o.calls)
	}
	if o.calls[0] != (call{"a.example.com", "203.0.113.7", "zone-user", "zone-pass"}) {
		t.Errorf("domain login not used: %+v", o.calls[0])
	}
	if o.calls[1].user != "own" || o.calls[1].pass != "secret" {
		t.Errorf("own login not used: %+v", o.calls[1])
	}

	s.Sync(ctx, "", false)
	if len(o.calls) != 2 {
		t.Fatalf("second sync with the same IP sent %d more updates", len(o.calls)-2)
	}

	ip.ip = "198.51.100.9"
	s.Sync(ctx, "", false)
	if len(o.calls) != 4 {
		t.Fatalf("IP change: %d calls, want 4", len(o.calls))
	}
	d := st.Snapshot()
	if d.PublicIP != "198.51.100.9" || d.Hosts[0].LastIP != "198.51.100.9" || d.Hosts[0].LastChangeAt == nil {
		t.Errorf("state not saved: %+v", d)
	}

	s.Sync(ctx, "", true)
	if len(o.calls) != 6 {
		t.Errorf("force: %d calls, want 6", len(o.calls))
	}
}

func TestPermanentErrorBlocksUntilForced(t *testing.T) {
	s, st, _, o := setup(t, store.Host{ID: "a", Hostname: "a.example.com", Enabled: true})
	o.answer["a.example.com"] = ovh.Result{Code: "badauth", Message: "bad login", Permanent: true}
	ctx := context.Background()

	r := s.Sync(ctx, "", false)
	if r.Hosts[0].Action != "failed" || !st.Snapshot().Hosts[0].Blocked {
		t.Fatalf("report %+v, host %+v", r, st.Snapshot().Hosts[0])
	}
	r = s.Sync(ctx, "", false)
	if len(o.calls) != 1 || r.Hosts[0].Action != "skipped" {
		t.Fatalf("blocked host was retried: %+v", r)
	}

	delete(o.answer, "a.example.com")
	r = s.Sync(ctx, "a", false) // a single-host sync always sends
	if len(o.calls) != 2 || r.Hosts[0].Action != "updated" || st.Snapshot().Hosts[0].Blocked {
		t.Fatalf("manual sync: report %+v", r)
	}
}

func TestTemporaryErrorIsRetried(t *testing.T) {
	s, _, _, o := setup(t, store.Host{ID: "a", Hostname: "a.example.com", Enabled: true})
	o.answer["a.example.com"] = ovh.Result{Code: "911", Message: "server error"}
	ctx := context.Background()
	s.Sync(ctx, "", false)
	s.Sync(ctx, "", false)
	if len(o.calls) != 2 {
		t.Fatalf("temporary error: %d calls, want 2", len(o.calls))
	}
}

func TestIPLookupFailureSendsNothing(t *testing.T) {
	s, st, ip, o := setup(t, store.Host{ID: "a", Hostname: "a.example.com", Enabled: true})
	ip.err = errors.New("offline")
	r := s.Sync(context.Background(), "", false)
	if r.Error == "" || len(o.calls) != 0 || st.Snapshot().PublicIPError != "offline" {
		t.Fatalf("report %+v, calls %d", r, len(o.calls))
	}
	if ev := s.Events(10); len(ev) != 1 || ev[0].Level != "error" {
		t.Errorf("events = %+v", ev)
	}
}

func TestHostWithoutLoginIsNotSent(t *testing.T) {
	s, st, _, o := setup(t, store.Host{ID: "a", Hostname: "home.other.org", Enabled: true})
	r := s.Sync(context.Background(), "", false)
	if len(o.calls) != 0 {
		t.Fatalf("OVH called without a login: %+v", o.calls)
	}
	if r.Hosts[0].Result != "nologin" || !st.Snapshot().Hosts[0].Blocked {
		t.Fatalf("report %+v", r)
	}
}
