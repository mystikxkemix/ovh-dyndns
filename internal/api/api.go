// Package api serves the JSON API described in web/openapi.json, the spec
// itself, and the small web page that uses the API.
package api

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mystikxkemix/ovh-dyndns/internal/store"
	"github.com/mystikxkemix/ovh-dyndns/internal/syncer"
)

//go:embed web
var webFiles embed.FS

// Server holds the dependencies of the handlers.
type Server struct {
	Store   *store.Store
	Syncer  *syncer.Syncer
	Token   string // empty: no authentication
	Version string
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFiles, "web")

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": s.Version})
	})
	// The spec and the page are public: they hold no data.
	mux.HandleFunc("GET /openapi.json", s.openAPI(static))
	// No method in this pattern: "GET /" would conflict with "/api/" below.
	mux.Handle("/", http.FileServerFS(static))

	api := http.NewServeMux()
	api.HandleFunc("GET /api/status", s.getStatus)
	api.HandleFunc("GET /api/settings", s.getSettings)
	api.HandleFunc("PATCH /api/settings", s.patchSettings)
	api.HandleFunc("GET /api/hosts", s.listHosts)
	api.HandleFunc("POST /api/hosts", s.createHost)
	api.HandleFunc("GET /api/hosts/{id}", s.getHost)
	api.HandleFunc("PATCH /api/hosts/{id}", s.patchHost)
	api.HandleFunc("DELETE /api/hosts/{id}", s.deleteHost)
	api.HandleFunc("POST /api/hosts/{id}/sync", s.syncHost)
	api.HandleFunc("POST /api/sync", s.syncAll)
	api.HandleFunc("GET /api/events", s.listEvents)
	api.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "no such endpoint, see /openapi.json")
	})
	mux.Handle("/api/", s.auth(api))
	return mux
}

// auth checks the bearer token on /api/* when API_TOKEN is set.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Token != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
				writeError(w, http.StatusUnauthorized, "missing or wrong bearer token")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// openAPI serves the spec with "servers" set to the URL the caller used, so a
// client can call the API with the paths as written.
func (s *Server) openAPI(static fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := fs.ReadFile(static, "openapi.json")
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		var spec map[string]any
		if err := json.Unmarshal(raw, &spec); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		scheme := "http"
		if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
			scheme = "https"
		}
		spec["servers"] = []map[string]string{{"url": scheme + "://" + r.Host}}
		if info, ok := spec["info"].(map[string]any); ok {
			info["version"] = s.Version
		}
		writeJSON(w, http.StatusOK, spec)
	}
}

// ---- Views (what the API returns; passwords never leave the server) ----

type hostView struct {
	ID                  string     `json:"id"`
	Hostname            string     `json:"hostname"`
	Username            string     `json:"username"`
	UsesDefaultUsername bool       `json:"usesDefaultUsername"`
	HasPassword         bool       `json:"hasPassword"`
	UsesDefaultPassword bool       `json:"usesDefaultPassword"`
	Enabled             bool       `json:"enabled"`
	State               string     `json:"state"`
	LastIP              string     `json:"lastIp"`
	LastResult          string     `json:"lastResult"`
	LastMessage         string     `json:"lastMessage"`
	LastSyncAt          *time.Time `json:"lastSyncAt"`
	LastChangeAt        *time.Time `json:"lastChangeAt"`
	Blocked             bool       `json:"blocked"`
}

func toView(h store.Host, d store.Data) hostView {
	v := hostView{
		ID: h.ID, Hostname: h.Hostname, Username: h.Username, Enabled: h.Enabled,
		HasPassword: h.Password != "", LastIP: h.LastIP, LastResult: h.LastResult,
		LastMessage: h.LastMessage, LastSyncAt: h.LastSyncAt, LastChangeAt: h.LastChangeAt,
		Blocked: h.Blocked,
	}
	if h.Username == "" {
		v.Username, v.UsesDefaultUsername = d.Settings.DefaultUsername, true
	}
	if h.Password == "" {
		v.HasPassword, v.UsesDefaultPassword = d.Settings.DefaultPassword != "", true
	}
	v.State = hostState(h, d.PublicIP)
	return v
}

// hostState sums up a host in one word for the page and for scripts.
func hostState(h store.Host, publicIP string) string {
	ok := h.LastResult == "good" || h.LastResult == "nochg"
	switch {
	case !h.Enabled:
		return "disabled"
	case h.Blocked:
		return "blocked"
	case h.LastResult != "" && !ok:
		return "error"
	case ok && h.LastIP == publicIP:
		return "ok"
	default:
		return "pending"
	}
}

type settingsView struct {
	IntervalSeconds    int      `json:"intervalSeconds"`
	DefaultUsername    string   `json:"defaultUsername"`
	HasDefaultPassword bool     `json:"hasDefaultPassword"`
	IPSources          []string `json:"ipSources"`
}

func toSettingsView(st store.Settings) settingsView {
	return settingsView{
		IntervalSeconds: st.IntervalSeconds, DefaultUsername: st.DefaultUsername,
		HasDefaultPassword: st.DefaultPassword != "", IPSources: st.IPSources,
	}
}

// ---- Handlers ----

func (s *Server) getStatus(w http.ResponseWriter, _ *http.Request) {
	d := s.Store.Snapshot()
	counts := map[string]int{"total": len(d.Hosts), "ok": 0, "pending": 0, "error": 0, "blocked": 0, "disabled": 0}
	for _, h := range d.Hosts {
		counts[hostState(h, d.PublicIP)]++
	}
	var next *time.Time
	if t := s.Syncer.NextRunAt(); !t.IsZero() {
		t = t.UTC()
		next = &t
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":          s.Version,
		"publicIp":         d.PublicIP,
		"publicIpSource":   d.PublicIPSource,
		"publicIpAt":       d.PublicIPAt,
		"publicIpChangeAt": d.PublicIPChangeAt,
		"publicIpError":    d.PublicIPError,
		"intervalSeconds":  d.Settings.IntervalSeconds,
		"nextSyncAt":       next,
		"hosts":            counts,
	})
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, toSettingsView(s.Store.Snapshot().Settings))
}

type settingsPatch struct {
	IntervalSeconds *int      `json:"intervalSeconds"`
	DefaultUsername *string   `json:"defaultUsername"`
	DefaultPassword *string   `json:"defaultPassword"`
	IPSources       *[]string `json:"ipSources"`
}

func (s *Server) patchSettings(w http.ResponseWriter, r *http.Request) {
	var in settingsPatch
	if !readJSON(w, r, &in) {
		return
	}
	if in.IntervalSeconds != nil && (*in.IntervalSeconds < store.MinIntervalSeconds || *in.IntervalSeconds > 86400) {
		writeError(w, http.StatusBadRequest, "intervalSeconds must be between 60 and 86400")
		return
	}
	if in.IPSources != nil {
		for _, u := range *in.IPSources {
			if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
				writeError(w, http.StatusBadRequest, "ipSources must be http(s) URLs")
				return
			}
		}
	}
	credsChanged := in.DefaultUsername != nil || in.DefaultPassword != nil
	err := s.Store.Update(func(d *store.Data) error {
		st := &d.Settings
		if in.IntervalSeconds != nil {
			st.IntervalSeconds = *in.IntervalSeconds
		}
		if in.DefaultUsername != nil {
			st.DefaultUsername = strings.TrimSpace(*in.DefaultUsername)
		}
		if in.DefaultPassword != nil {
			st.DefaultPassword = *in.DefaultPassword
		}
		if in.IPSources != nil {
			st.IPSources = *in.IPSources
		}
		if credsChanged {
			// New default login: retry the hosts that use it.
			for i := range d.Hosts {
				if d.Hosts[i].Username == "" || d.Hosts[i].Password == "" {
					resetStatus(&d.Hosts[i])
				}
			}
		}
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if in.IntervalSeconds != nil || credsChanged {
		s.Syncer.Reschedule()
	}
	s.getSettings(w, r)
}

func (s *Server) listHosts(w http.ResponseWriter, _ *http.Request) {
	d := s.Store.Snapshot()
	out := make([]hostView, 0, len(d.Hosts))
	for _, h := range d.Hosts {
		out = append(out, toView(h, d))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getHost(w http.ResponseWriter, r *http.Request) {
	d := s.Store.Snapshot()
	for _, h := range d.Hosts {
		if h.ID == r.PathValue("id") {
			writeJSON(w, http.StatusOK, toView(h, d))
			return
		}
	}
	writeError(w, http.StatusNotFound, store.ErrNotFound.Error())
}

type hostInput struct {
	Hostname *string `json:"hostname"`
	Username *string `json:"username"`
	Password *string `json:"password"`
	Enabled  *bool   `json:"enabled"`
}

var hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func cleanHostname(raw string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(h) > 253 || !hostnameRe.MatchString(h) {
		return "", errors.New("hostname must be a full domain name, like home.example.com")
	}
	return h, nil
}

var errDuplicate = errors.New("this hostname is already in the list")

func (s *Server) createHost(w http.ResponseWriter, r *http.Request) {
	var in hostInput
	if !readJSON(w, r, &in) {
		return
	}
	if in.Hostname == nil {
		writeError(w, http.StatusBadRequest, "hostname is required")
		return
	}
	name, err := cleanHostname(*in.Hostname)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h := store.Host{ID: store.NewID(), Hostname: name, Enabled: true}
	if in.Username != nil {
		h.Username = strings.TrimSpace(*in.Username)
	}
	if in.Password != nil {
		h.Password = *in.Password
	}
	if in.Enabled != nil {
		h.Enabled = *in.Enabled
	}
	err = s.Store.Update(func(d *store.Data) error {
		for _, x := range d.Hosts {
			if x.Hostname == name {
				return errDuplicate
			}
		}
		d.Hosts = append(d.Hosts, h)
		return nil
	})
	if errors.Is(err, errDuplicate) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The next automatic sync would also do it; this makes the new host
	// update within seconds.
	s.Syncer.Reschedule()
	writeJSON(w, http.StatusCreated, toView(h, s.Store.Snapshot()))
}

func (s *Server) patchHost(w http.ResponseWriter, r *http.Request) {
	var in hostInput
	if !readJSON(w, r, &in) {
		return
	}
	var name string
	if in.Hostname != nil {
		var err error
		if name, err = cleanHostname(*in.Hostname); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	id := r.PathValue("id")
	err := s.Store.Update(func(d *store.Data) error {
		idx := -1
		for i, x := range d.Hosts {
			if x.ID == id {
				idx = i
			} else if name != "" && x.Hostname == name {
				return errDuplicate
			}
		}
		if idx < 0 {
			return store.ErrNotFound
		}
		h := &d.Hosts[idx]
		if name != "" {
			h.Hostname = name
		}
		if in.Username != nil {
			h.Username = strings.TrimSpace(*in.Username)
		}
		if in.Password != nil {
			h.Password = *in.Password
		}
		if in.Enabled != nil {
			h.Enabled = *in.Enabled
		}
		if in.Hostname != nil || in.Username != nil || in.Password != nil || in.Enabled != nil {
			resetStatus(h)
		}
		return nil
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case errors.Is(err, errDuplicate):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Syncer.Reschedule()
	s.getHost(w, r)
}

// resetStatus forgets the last result, so the next sync sends an update.
func resetStatus(h *store.Host) {
	h.LastResult, h.LastMessage, h.Blocked = "", "", false
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.Store.Update(func(d *store.Data) error {
		for i, x := range d.Hosts {
			if x.ID == id {
				d.Hosts = append(d.Hosts[:i], d.Hosts[i+1:]...)
				return nil
			}
		}
		return store.ErrNotFound
	})
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) syncAll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Force bool `json:"force"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &in) {
		return
	}
	writeJSON(w, http.StatusOK, s.Syncer.Sync(r.Context(), "", in.Force))
}

func (s *Server) syncHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found := false
	for _, h := range s.Store.Snapshot().Hosts {
		found = found || h.ID == id
	}
	if !found {
		writeError(w, http.StatusNotFound, store.ErrNotFound.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.Syncer.Sync(r.Context(), id, true))
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	writeJSON(w, http.StatusOK, s.Syncer.Events(limit))
}

// ---- JSON helpers ----

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
