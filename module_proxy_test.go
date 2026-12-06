package solution

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	health "google.golang.org/grpc/health/grpc_health_v1"
)

func TestModuleRelayIgnoresEnvironmentProxy(t *testing.T) {
	const child = "SOLUTION_TEST_MODULE_PROXY_CHILD"
	if os.Getenv(child) == "1" {
		conn, err := dialModule("https://192.0.2.1:443", meshTransport{}, "fixture module")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, _ = health.NewHealthClient(conn).Check(ctx, &health.HealthCheckRequest{})
		return
	}

	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	// A fresh process reads these settings before gRPC caches its proxy policy.
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestModuleRelayIgnoresEnvironmentProxy$")
	cmd.Env = append(os.Environ(), child+"=1", "HTTPS_PROXY="+proxy.URL, "https_proxy="+proxy.URL,
		"HTTP_PROXY="+proxy.URL, "http_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("module dial fixture: %v: %s", err, output)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("module relay contacted the environment proxy %d times", n)
	}
}
