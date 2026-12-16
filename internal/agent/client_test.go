package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestClientRetryBackoffAndNoRetryOn4xx(t *testing.T) {
	// 1. Transient 503 twice, then 202 Accepted on attempt 3
	var calls int32
	c := NewClient("https://karon.test.internal", "secret-token")
	c.retryBaseDur = 1 * time.Millisecond
	c.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := atomic.AddInt32(&calls, 1)
			rec := httptest.NewRecorder()
			if n < 3 {
				rec.WriteHeader(http.StatusServiceUnavailable)
				_, _ = rec.WriteString("restarting")
			} else {
				rec.WriteHeader(http.StatusAccepted)
				_, _ = rec.WriteString(`{"status":"accepted"}`)
			}
			return rec.Result(), nil
		}),
	}

	snap := &model.Snapshot{AgentID: "retry-test", App: model.AppMeta{Name: "app", Environment: "prod"}}
	if err := c.Submit(context.Background(), snap); err != nil {
		t.Fatalf("expected submit to succeed on attempt 3, got %v", err)
	}
	if atomic.LoadInt32(&calls) != 3 {
		t.Fatalf("expected 3 attempts, got %d", calls)
	}

	// 2. Permanent 401 Unauthorized must NOT retry
	atomic.StoreInt32(&calls, 0)
	c.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			atomic.AddInt32(&calls, 1)
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusUnauthorized)
			_, _ = rec.WriteString("invalid api key")
			return rec.Result(), nil
		}),
	}
	if err := c.Submit(context.Background(), snap); err == nil {
		t.Fatalf("expected 401 error")
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("expected 401 to fail immediately without retry, got %d calls", calls)
	}
}
