// Package ovh sends DynHost updates to OVH with the DynDNS protocol:
// GET <endpoint>?system=dyndns&hostname=<host>&myip=<ip> with basic auth.
package ovh

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultEndpoint is the update URL from the OVH DynHost guide.
const DefaultEndpoint = "https://dns.eu.ovhapis.com/nic/update"

// Result is the parsed answer of OVH.
type Result struct {
	// Code is the first word of the answer: good, nochg, badauth, nohost,
	// notfqdn, abuse, badagent, 911, dnserr, or "error" for a network or
	// unknown failure.
	Code string
	// Message is the full answer (or the error text).
	Message string
	// OK is true when the record now has the requested IP.
	OK bool
	// Permanent is true when retrying with the same input cannot succeed.
	Permanent bool
}

// Client calls the OVH endpoint.
type Client struct {
	Endpoint  string
	UserAgent string
	HTTP      *http.Client
}

// New returns a client with a 20 second timeout.
func New(endpoint, userAgent string) *Client {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	return &Client{
		Endpoint:  endpoint,
		UserAgent: userAgent,
		HTTP:      &http.Client{Timeout: 20 * time.Second},
	}
}

// Update asks OVH to point hostname to ip.
func (c *Client) Update(ctx context.Context, hostname, ip, username, password string) Result {
	q := url.Values{}
	q.Set("system", "dyndns")
	q.Set("hostname", hostname)
	q.Set("myip", ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return Result{Code: "error", Message: err.Error(), Permanent: true}
	}
	req.SetBasicAuth(username, password)
	req.Header.Set("User-Agent", c.UserAgent)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Result{Code: "error", Message: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return Parse(resp.StatusCode, string(body))
}

// Parse turns an HTTP status and body into a Result.
func Parse(status int, body string) Result {
	msg := strings.TrimSpace(body)
	if status == http.StatusUnauthorized {
		return Result{Code: "badauth", Message: "bad DynHost username or password", Permanent: true}
	}
	code := ""
	if fields := strings.Fields(msg); len(fields) > 0 {
		code = strings.ToLower(fields[0])
	}
	switch code {
	case "good", "nochg":
		return Result{Code: code, Message: msg, OK: true}
	case "badauth", "nohost", "notfqdn", "abuse", "badagent", "numhost":
		return Result{Code: code, Message: describe(code, msg), Permanent: true}
	case "911", "dnserr":
		return Result{Code: code, Message: describe(code, msg)}
	}
	if status >= 500 {
		return Result{Code: "error", Message: fmt.Sprintf("HTTP %d: %s", status, msg)}
	}
	if status >= 400 {
		return Result{Code: "error", Message: fmt.Sprintf("HTTP %d: %s", status, msg), Permanent: true}
	}
	return Result{Code: "error", Message: "unexpected answer: " + msg}
}

func describe(code, raw string) string {
	text := map[string]string{
		"badauth":  "bad DynHost username or password",
		"nohost":   "this hostname is not a DynHost record of this login",
		"notfqdn":  "the hostname is not a full domain name",
		"abuse":    "OVH blocked the host for too many updates",
		"badagent": "OVH refused the client",
		"numhost":  "too many hosts in one request",
		"911":      "OVH server error, will retry",
		"dnserr":   "OVH DNS error, will retry",
	}[code]
	if text == "" || raw == "" || strings.EqualFold(raw, code) {
		if text == "" {
			return raw
		}
		return text
	}
	return text + " (" + raw + ")"
}
