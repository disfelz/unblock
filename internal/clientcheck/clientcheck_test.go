package clientcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClientChecksFallbackAndMask(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer primary.Close()
	var calls atomic.Int32
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			fmt.Fprintln(w, "192.0.2.10")
		} else {
			fmt.Fprintln(w, "198.51.100.6")
		}
	}))
	defer secondary.Close()
	c := &Checker{http: secondary.Client(), endpoints: []string{primary.URL, secondary.URL},
		resolver: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.8")}, nil
		},
	}
	before := c.CheckBeforePilot(t.Context())
	during := c.CheckDuringPilot(t.Context(), before)
	if !before.DNSOK || !during.During.HTTPSOK || during.EgressChanged == nil || !*during.EgressChanged {
		t.Fatalf("%+v", during)
	}
	payload, err := json.Marshal(during)
	if err != nil || strings.Contains(string(payload), "192.0.2.10") || strings.Contains(string(payload), "198.51.100.6") ||
		!strings.Contains(string(payload), "198.51.100.0/24") {
		t.Fatalf("mask: %s %v", payload, err)
	}
}
