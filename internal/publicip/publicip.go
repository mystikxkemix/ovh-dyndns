// Package publicip finds the public IPv4 address of the network the
// container runs in, by asking plain-text "what is my IP" services.
package publicip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Resolver asks the sources in order and returns the first valid answer.
type Resolver struct {
	HTTP      *http.Client
	UserAgent string
}

// New returns a resolver that only uses IPv4 connections, so a source that
// also listens on IPv6 still answers with the IPv4 address.
func New(userAgent string) *Resolver {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Resolver{
		HTTP:      &http.Client{Timeout: 15 * time.Second, Transport: transport},
		UserAgent: userAgent,
	}
}

// Lookup returns the IP and the source that gave it.
func (r *Resolver) Lookup(ctx context.Context, sources []string) (string, string, error) {
	errs := make([]error, 0, len(sources))
	for _, src := range sources {
		ip, err := r.ask(ctx, src)
		if err == nil {
			return ip, src, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", src, err))
	}
	if len(errs) == 0 {
		return "", "", errors.New("no IP source configured")
	}
	return "", "", errors.Join(errs...)
}

func (r *Resolver) ask(ctx context.Context, src string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", r.UserAgent)
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}
	return Validate(strings.TrimSpace(string(body)))
}

// Validate accepts only a public IPv4 address (DynHost records are A records).
func Validate(text string) (string, error) {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return "", fmt.Errorf("not an IP address: %q", text)
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return "", fmt.Errorf("not an IPv4 address: %s", addr)
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(addr) {
		return "", fmt.Errorf("not a public address: %s", addr)
	}
	return addr.String(), nil
}
