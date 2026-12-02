// Package store keeps the configuration (settings and DynHost entries) and the
// last sync status in one JSON file. Every change is written to disk at once,
// through a temporary file, so a crash never leaves a half-written file.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Default values used when the file is new or a field is empty.
const (
	DefaultIntervalSeconds = 300
	MinIntervalSeconds     = 60
)

// DefaultIPSources answer with the caller's public IPv4 address as plain text.
var DefaultIPSources = []string{
	"https://api.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://checkip.amazonaws.com",
}

// Settings apply to every host.
type Settings struct {
	// IntervalSeconds is the time between two public IP checks.
	IntervalSeconds int `json:"intervalSeconds"`
	// DefaultUsername and DefaultPassword are used by hosts without their own
	// DynHost login. OVH often uses one login for all the subdomains of a zone.
	DefaultUsername string `json:"defaultUsername"`
	DefaultPassword string `json:"defaultPassword"`
	// IPSources are tried in order until one returns a valid public IPv4.
	IPSources []string `json:"ipSources"`
}

// Host is one DynHost record (a hostname that must point to the home IP).
type Host struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Username string `json:"username"`
	Password string `json:"password"`
	Enabled  bool   `json:"enabled"`

	// Status of the last update sent to OVH.
	LastIP       string     `json:"lastIp"`
	LastResult   string     `json:"lastResult"`
	LastMessage  string     `json:"lastMessage"`
	LastSyncAt   *time.Time `json:"lastSyncAt"`
	LastChangeAt *time.Time `json:"lastChangeAt"`
	// Blocked is true after an error that a retry cannot fix (bad login,
	// unknown host). Automatic syncs skip the host until it is edited or
	// synced by hand.
	Blocked bool `json:"blocked"`
}

// Data is the whole content of the file.
type Data struct {
	Settings         Settings   `json:"settings"`
	Hosts            []Host     `json:"hosts"`
	PublicIP         string     `json:"publicIp"`
	PublicIPSource   string     `json:"publicIpSource"`
	PublicIPAt       *time.Time `json:"publicIpAt"`
	PublicIPError    string     `json:"publicIpError"`
	PublicIPChangeAt *time.Time `json:"publicIpChangeAt"`
}

// ErrNotFound is returned when no host has the given id.
var ErrNotFound = errors.New("host not found")

// Store is safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	path string
	data Data
}

// Open loads the file, or starts with defaults when it does not exist yet.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// New install: keep the defaults below.
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", path, err)
	default:
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	s.data.Settings = Normalize(s.data.Settings)
	if s.data.Hosts == nil {
		s.data.Hosts = []Host{}
	}
	return s, nil
}

// Normalize fills empty or invalid settings with defaults.
func Normalize(st Settings) Settings {
	if st.IntervalSeconds == 0 {
		st.IntervalSeconds = DefaultIntervalSeconds
	}
	if st.IntervalSeconds < MinIntervalSeconds {
		st.IntervalSeconds = MinIntervalSeconds
	}
	if len(st.IPSources) == 0 {
		st.IPSources = append([]string(nil), DefaultIPSources...)
	}
	return st
}

// Snapshot returns a deep copy, so callers can read it without the lock.
func (s *Store) Snapshot() Data {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.data)
}

// Update changes the data under the lock and saves it. When fn returns an
// error, nothing is changed.
func (s *Store) Update(fn func(d *Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clone(s.data)
	if err := fn(&next); err != nil {
		return err
	}
	next.Settings = Normalize(next.Settings)
	if err := s.save(next); err != nil {
		return err
	}
	s.data = next
	return nil
}

// UpdateHost runs fn on the host with the given id and saves it.
func (s *Store) UpdateHost(id string, fn func(h *Host) error) (Host, error) {
	var out Host
	err := s.Update(func(d *Data) error {
		for i := range d.Hosts {
			if d.Hosts[i].ID == id {
				if err := fn(&d.Hosts[i]); err != nil {
					return err
				}
				out = d.Hosts[i]
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

// save writes the file with owner-only rights: it holds DynHost passwords.
func (s *Store) save(d Data) error {
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// NewID returns a random 16-character hex id.
func NewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func clone(d Data) Data {
	out := d
	out.Hosts = append([]Host(nil), d.Hosts...)
	out.Settings.IPSources = append([]string(nil), d.Settings.IPSources...)
	if out.Hosts == nil {
		out.Hosts = []Host{}
	}
	return out
}
