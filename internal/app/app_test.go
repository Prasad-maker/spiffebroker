package app_test

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/Prasad-maker/spiffebroker/internal/app"
	"github.com/Prasad-maker/spiffebroker/internal/config"
)

var token = strings.Repeat("p", 40)

// load returns the configuration of a broker on the in-memory store, with
// extra SPIFFEBROKER_* settings.
func load(t *testing.T, extra map[string]string) config.Serve {
	t.Helper()
	env := map[string]string{
		"SPIFFEBROKER_STORE":                "memory",
		"SPIFFEBROKER_EPHEMERAL_KEK":        "true",
		"SPIFFEBROKER_PLATFORM_ADMIN_TOKEN": token,
		"SPIFFEBROKER_HTTP_ADDR":            "127.0.0.1:0",
		"SPIFFEBROKER_ADMIN_ADDR":           "127.0.0.1:0",
		"SPIFFEBROKER_SHUTDOWN_TIMEOUT":     "5s",
	}
	maps.Copy(env, extra)
	cfg, err := config.LoadServe(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestServeAndDrain(t *testing.T) {
	cfg := load(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	b, err := app.New(ctx, cfg, slog.New(slog.DiscardHandler), "test")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()

	// No keep-alives: a spare connection the client pre-dials but never uses
	// counts as active for up to 5s during http.Server.Shutdown.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(url string) int {
		resp, err := client.Get(url)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	deadline := time.Now().Add(10 * time.Second)
	for get("http://"+b.AdminAddr()+"/readyz") != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("never ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	req, _ := http.NewRequest(http.MethodPost, "http://"+b.APIAddr()+"/spiffebroker.v1.AdminService/CreateTenant",
		strings.NewReader(`{"name":"Acme","trustDomain":"acme.test"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CreateTenant: %s", resp.Status)
	}
	if code := get("http://" + b.APIAddr() + "/td/acme.test/jwks"); code != http.StatusOK {
		t.Fatalf("jwks: %d", code)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	if code := get("http://" + b.APIAddr() + "/td/acme.test/jwks"); code != 0 {
		t.Fatalf("API still serving after shutdown: %d", code)
	}
}

func TestMemoryLimitTunesTheGarbageCollector(t *testing.T) {
	gc, limit := debug.SetGCPercent(100), debug.SetMemoryLimit(math.MaxInt64)
	t.Cleanup(func() {
		debug.SetGCPercent(gc)
		debug.SetMemoryLimit(limit)
	})
	const container = 256 << 20
	for _, tc := range []struct {
		name, memoryLimit, gogc string
		wantGC                  int
		wantLimit               int64
	}{
		{"container limit", "268435456", "", 400, container - container/10},
		{"GOGC set by the operator", "268435456", "50", 100, container - container/10},
		{"no limit", "", "", 100, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			debug.SetGCPercent(100)
			debug.SetMemoryLimit(math.MaxInt64)
			t.Setenv("GOGC", tc.gogc)
			t.Setenv("GOMEMLIMIT", "")
			ctx, cancel := context.WithCancel(context.Background())
			b, err := app.New(ctx, load(t, map[string]string{"SPIFFEBROKER_MEMORY_LIMIT": tc.memoryLimit}),
				slog.New(slog.DiscardHandler), "test")
			if err != nil {
				t.Fatal(err)
			}
			cancel()
			if err := b.Run(ctx); err != nil {
				t.Fatal(err)
			}
			if got := debug.SetGCPercent(100); got != tc.wantGC {
				t.Errorf("GOGC = %d, want %d", got, tc.wantGC)
			}
			if got := debug.SetMemoryLimit(-1); got != tc.wantLimit {
				t.Errorf("memory limit = %d, want %d", got, tc.wantLimit)
			}
		})
	}
}
