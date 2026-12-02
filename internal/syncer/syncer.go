// Package syncer checks the public IP on a timer and pushes it to every
// enabled DynHost record whose IP is out of date.
package syncer

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/mystikxkemix/ovh-dyndns/internal/ovh"
	"github.com/mystikxkemix/ovh-dyndns/internal/store"
)

// IPLookup finds the public IP (implemented by publicip.Resolver).
type IPLookup interface {
	Lookup(ctx context.Context, sources []string) (ip string, source string, err error)
}

// Updater sends one DynHost update (implemented by ovh.Client).
type Updater interface {
	Update(ctx context.Context, hostname, ip, username, password string) ovh.Result
}

// Event is one line of the activity log.
type Event struct {
	Time     time.Time `json:"time"`
	Level    string    `json:"level"`
	Hostname string    `json:"hostname,omitempty"`
	Message  string    `json:"message"`
}

// HostOutcome tells what a sync did for one host.
type HostOutcome struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	// Action is "updated", "unchanged", "skipped" or "failed".
	Action  string `json:"action"`
	Result  string `json:"result,omitempty"`
	Message string `json:"message,omitempty"`
}

// Report is the result of one sync run.
type Report struct {
	StartedAt time.Time     `json:"startedAt"`
	PublicIP  string        `json:"publicIp"`
	Error     string        `json:"error,omitempty"`
	Hosts     []HostOutcome `json:"hosts"`
}

const maxEvents = 200

// Syncer is safe for concurrent use. Runs never overlap.
type Syncer struct {
	store   *store.Store
	ip      IPLookup
	updater Updater
	log     *slog.Logger

	runMu sync.Mutex // one sync at a time

	mu        sync.Mutex
	events    []Event
	nextRunAt time.Time
	wake      chan struct{}
}

// New builds a syncer.
func New(st *store.Store, ip IPLookup, updater Updater, log *slog.Logger) *Syncer {
	return &Syncer{store: st, ip: ip, updater: updater, log: log, wake: make(chan struct{}, 1)}
}

// Run syncs at start, then every IntervalSeconds, until ctx ends.
func (s *Syncer) Run(ctx context.Context) {
	for {
		s.Sync(ctx, "", false)
		interval := time.Duration(s.store.Snapshot().Settings.IntervalSeconds) * time.Second
		s.mu.Lock()
		s.nextRunAt = time.Now().Add(interval)
		s.mu.Unlock()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-s.wake:
			timer.Stop()
		}
	}
}

// Reschedule restarts the timer, e.g. after the interval changed.
func (s *Syncer) Reschedule() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// NextRunAt is the time of the next automatic sync.
func (s *Syncer) NextRunAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextRunAt
}

// Events returns the activity log, newest first.
func (s *Syncer) Events(limit int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.events) {
		limit = len(s.events)
	}
	out := make([]Event, 0, limit)
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, s.events[i])
	}
	return out
}

// Sync checks the public IP and updates the hosts that need it.
// onlyID limits the run to one host ("" for all). force sends the update even
// when the IP did not change, and also retries blocked hosts.
func (s *Syncer) Sync(ctx context.Context, onlyID string, force bool) Report {
	s.runMu.Lock()
	defer s.runMu.Unlock()

	report := Report{StartedAt: time.Now().UTC(), Hosts: []HostOutcome{}}
	snap := s.store.Snapshot()
	ip, source, err := s.ip.Lookup(ctx, snap.Settings.IPSources)
	now := time.Now().UTC()
	if err != nil {
		report.Error = "public IP lookup failed: " + err.Error()
		s.addEvent("error", "", report.Error)
		s.save(s.store.Update(func(d *store.Data) error {
			d.PublicIPError = err.Error()
			return nil
		}))
		return report
	}
	report.PublicIP = ip
	if snap.PublicIP != ip {
		if snap.PublicIP == "" {
			s.addEvent("info", "", "public IP is "+ip)
		} else {
			s.addEvent("info", "", "public IP changed from "+snap.PublicIP+" to "+ip)
		}
	}
	s.save(s.store.Update(func(d *store.Data) error {
		if d.PublicIP != ip {
			d.PublicIPChangeAt = &now
		}
		d.PublicIP, d.PublicIPSource, d.PublicIPAt, d.PublicIPError = ip, source, &now, ""
		return nil
	}))

	for _, h := range snap.Hosts {
		if onlyID != "" && h.ID != onlyID {
			continue
		}
		report.Hosts = append(report.Hosts, s.syncHost(ctx, snap, h, ip, force || onlyID != ""))
	}
	return report
}

func (s *Syncer) syncHost(ctx context.Context, d store.Data, h store.Host, ip string, force bool) HostOutcome {
	out := HostOutcome{ID: h.ID, Hostname: h.Hostname}
	switch {
	case !h.Enabled:
		out.Action, out.Message = "skipped", "disabled"
		return out
	case h.Blocked && !force:
		out.Action, out.Message = "skipped", "blocked after: "+h.LastMessage
		return out
	case !force && h.LastIP == ip && (h.LastResult == "good" || h.LastResult == "nochg"):
		out.Action = "unchanged"
		return out
	}

	user, pass, source, _ := d.Login(h)
	var res ovh.Result
	if source == store.LoginNone {
		// Never send an incomplete login: OVH would count it as a failed auth.
		res = ovh.Result{Code: "nologin", Permanent: true,
			Message: "no DynHost login: add one for its domain, or give the host its own"}
	} else {
		res = s.updater.Update(ctx, h.Hostname, ip, user, pass)
	}
	now := time.Now().UTC()
	_, err := s.store.UpdateHost(h.ID, func(x *store.Host) error {
		x.LastResult, x.LastMessage, x.LastSyncAt = res.Code, res.Message, &now
		x.Blocked = res.Permanent
		if res.OK {
			if x.LastIP != ip {
				x.LastChangeAt = &now
			}
			x.LastIP = ip
		}
		return nil
	})
	// ErrNotFound: the host was deleted during the run; nothing to save.
	if !errors.Is(err, store.ErrNotFound) {
		s.save(err)
	}

	out.Result, out.Message = res.Code, res.Message
	if res.OK {
		out.Action = "updated"
		s.addEvent("info", h.Hostname, res.Code+" "+ip)
	} else {
		out.Action = "failed"
		s.addEvent("error", h.Hostname, res.Message)
	}
	return out
}

// save logs a failed write of the data file.
func (s *Syncer) save(err error) {
	if err != nil {
		s.addEvent("error", "", "cannot save the data file: "+err.Error())
	}
}

func (s *Syncer) addEvent(level, hostname, msg string) {
	if level == "error" {
		s.log.Warn(msg, "host", hostname)
	} else {
		s.log.Info(msg, "host", hostname)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, Event{Time: time.Now().UTC(), Level: level, Hostname: hostname, Message: msg})
	if len(s.events) > maxEvents {
		s.events = s.events[len(s.events)-maxEvents:]
	}
}
