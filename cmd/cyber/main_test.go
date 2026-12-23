package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hanzoai/cyber/pkg/control"
	luxlog "lux.network/log"
	"zap-proto.io/zip"
)

// Standalone treats a caller with no identity as this machine's org, so it may only
// be served to this machine.
func TestStandaloneStaysOnThisMachine(t *testing.T) {
	for _, addr := range []string{":8787", "0.0.0.0:8787", "http://192.0.2.1:8787", "[::]:8787"} {
		err := runServe([]string{"-addr", addr, "-data-dir", t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{"", "127.0.0.1:8787", "http://localhost:8787", "[::1]:8787"} {
		if !loopback(addr) {
			t.Errorf("%q is this machine", addr)
		}
	}
}

func newBuildTestApp(t *testing.T, standalone bool) *zip.App {
	t.Helper()
	store, err := control.OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	engine := control.NewEngine(store, control.EngineConfig{Standalone: standalone})
	return buildApp(luxlog.NewNoOpLogger(), store, engine, standalone)
}

func TestCORSNonStandaloneStrictVsStandaloneLoopback(t *testing.T) {
	cfg := zip.TestConfig{Timeout: 10 * time.Second, FailOnTimeout: true}

	t.Run("non-standalone", func(t *testing.T) {
		app := newBuildTestApp(t, false)
		if lints := app.Lint(); len(lints) != 0 {
			t.Fatalf("unexpected zip lint warnings: %v", lints)
		}

		// No Origin header must never emit wildcard "*".
		req := httptest.NewRequest(http.MethodGet, "/v1/cyber/health", nil)
		resp, err := app.Test(req, cfg)
		if err != nil {
			t.Fatalf("GET /v1/cyber/health: %v", err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("no-origin Access-Control-Allow-Origin = %q, want empty", got)
		}

		// Trusted Hanzo origins are echoed with Vary: Origin.
		for _, origin := range []string{"https://cyber.hanzo.ai", "https://hanzo.app", "https://hanzo.ai"} {
			for _, method := range []string{http.MethodGet, http.MethodOptions} {
				path := "/v1/cyber/health"
				wantCode := http.StatusOK
				if method == http.MethodOptions {
					path = "/v1/cyber/engagements"
					wantCode = http.StatusNoContent
				}
				req := httptest.NewRequest(method, path, nil)
				req.Header.Set("Origin", origin)
				resp, err := app.Test(req, cfg)
				if err != nil {
					t.Fatalf("%s %s origin=%s: %v", method, path, origin, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != wantCode {
					t.Fatalf("%s %s origin=%s status = %d, want %d", method, path, origin, resp.StatusCode, wantCode)
				}
				if got := resp.Header.Get("Access-Control-Allow-Origin"); got != origin {
					t.Fatalf("%s %s origin=%s ACAO = %q, want %q", method, path, origin, got, origin)
				}
				if got := resp.Header.Get("Vary"); got != "Origin" {
					t.Fatalf("%s %s origin=%s Vary = %q, want Origin", method, path, origin, got)
				}
			}
		}

		// Untrusted and localhost origins are refused (no ACAO header) in non-standalone mode.
		for _, origin := range []string{
			"https://evil.example",
			"https://cyber.hanzo.ai.evil.com",
			"http://localhost:3000",
			"http://127.0.0.1:8787",
		} {
			req := httptest.NewRequest(http.MethodGet, "/v1/cyber/health", nil)
			req.Header.Set("Origin", origin)
			resp, err := app.Test(req, cfg)
			if err != nil {
				t.Fatalf("GET /v1/cyber/health origin=%s: %v", origin, err)
			}
			_ = resp.Body.Close()
			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
				t.Fatalf("non-standalone untrusted origin=%s got ACAO=%q, want empty", origin, got)
			}
		}
	})

	t.Run("standalone", func(t *testing.T) {
		app := newBuildTestApp(t, true)

		// Trusted + localhost/127.0.0.1 origins are allowed in standalone mode.
		for _, origin := range []string{
			"https://cyber.hanzo.ai",
			"https://hanzo.app",
			"https://hanzo.ai",
			"http://localhost",
			"http://localhost:3000",
			"http://localhost:5173",
			"https://localhost:8787",
			"http://127.0.0.1:8787",
			"http://[::1]:8787",
		} {
			req := httptest.NewRequest(http.MethodGet, "/v1/cyber/health", nil)
			req.Header.Set("Origin", origin)
			resp, err := app.Test(req, cfg)
			if err != nil {
				t.Fatalf("standalone GET /v1/cyber/health origin=%s: %v", origin, err)
			}
			_ = resp.Body.Close()
			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != origin {
				t.Fatalf("standalone origin=%s ACAO = %q, want %q", origin, got, origin)
			}
		}

		// Untrusted / spoofed origins are still denied (never wildcard "*").
		for _, origin := range []string{
			"",
			"https://evil.example",
			"http://localhost.evil.com",
			"http://127.0.0.1@evil.com",
			"http://localhost:3000/path",
		} {
			req := httptest.NewRequest(http.MethodGet, "/v1/cyber/health", nil)
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			resp, err := app.Test(req, cfg)
			if err != nil {
				t.Fatalf("standalone GET /v1/cyber/health origin=%s: %v", origin, err)
			}
			_ = resp.Body.Close()
			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
				t.Fatalf("standalone untrusted origin=%q got ACAO=%q, want empty", origin, got)
			}
		}
	})
}

func TestBuildAppNonStandaloneAuthAndMCP(t *testing.T) {
	cfg := zip.TestConfig{Timeout: 10 * time.Second, FailOnTimeout: true}
	app := newBuildTestApp(t, false)

	// Unauthenticated POST with empty body -> 401 before body validation.
	req := httptest.NewRequest(http.MethodPost, "/v1/cyber/engagements", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, cfg)
	if err != nil {
		t.Fatalf("POST /v1/cyber/engagements: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /v1/cyber/engagements = %d (%s), want 401", resp.StatusCode, b)
	}

	// Unauthenticated POST /mcp initialize & tools/list -> 401.
	for _, payload := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, cfg)
		if err != nil {
			t.Fatalf("POST /mcp: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated POST /mcp = %d (%s), want 401", resp.StatusCode, b)
		}
	}

	// Public endpoints remain 200.
	for _, path := range []string{"/v1/cyber/health", "/.well-known/openapi.json"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		resp, err := app.Test(req, cfg)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d (%s), want 200", path, resp.StatusCode, b)
		}
	}
}
