package publicip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidate(t *testing.T) {
	good := []string{"203.0.113.7", "8.8.8.8", "::ffff:8.8.8.8"}
	bad := []string{"", "hello", "192.168.1.1", "10.0.0.1", "172.16.0.1", "127.0.0.1", "100.64.1.1", "169.254.1.1", "0.0.0.0", "2001:db8::1"}
	for _, s := range good {
		if _, err := Validate(s); err != nil {
			t.Errorf("Validate(%q) error: %v", s, err)
		}
	}
	for _, s := range bad {
		if _, err := Validate(s); err == nil {
			t.Errorf("Validate(%q) accepted", s)
		}
	}
}

func TestLookupFallsBackToNextSource(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer broken.Close()
	private := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.168.1.10"))
	}))
	defer private.Close()
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer ok.Close()

	ip, src, err := New("test").Lookup(context.Background(), []string{broken.URL, private.URL, ok.URL})
	if err != nil || ip != "203.0.113.7" || src != ok.URL {
		t.Fatalf("Lookup = %q %q %v", ip, src, err)
	}

	if _, _, err := New("test").Lookup(context.Background(), []string{broken.URL}); err == nil {
		t.Fatal("Lookup with only a broken source should fail")
	}
}
