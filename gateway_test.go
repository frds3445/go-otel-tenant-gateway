package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testTenantUUID = "550e8400-e29b-41d4-a716-446655440000"

type expectedStatusCase struct {
	token string
	want  int
}

func testEnvelopeKey() EnvelopeKey {
	var key EnvelopeKey
	for i := range key {
		key[i] = byte(i + 17)
	}
	return key
}

func assertSnapshotOrder(t *testing.T, exporter *RingSpanExporter, wantSecondSpanID string) {
	t.Helper()
	snap := exporter.Snapshot()
	if len(snap) != 2 {
		t.Fatalf("expected 2 ring buffer entries, got %d", len(snap))
	}
	if snap[0].Operation != "second" {
		t.Fatalf("expected oldest surviving entry to be second, got %q", snap[0].Operation)
	}
	if snap[1].SpanID != wantSecondSpanID {
		t.Fatalf("expected newest span %q, got %q", wantSecondSpanID, snap[1].SpanID)
	}
}

func assertBreakerTransitions(t *testing.T, cb *CircuitBreaker) {
	t.Helper()
	if cb.State() != StateOpen {
		t.Fatalf("expected StateOpen, got %v", cb.State())
	}
	if cb.Allow(int64(2 * time.Second)) {
		t.Fatalf("expected open breaker to reject requests during cooldown")
	}
	probeAt := 200 + int64(6*time.Second)
	if !cb.Allow(probeAt) {
		t.Fatalf("expected half-open probe admission after cooldown")
	}
	if cb.Allow(probeAt + 1) {
		t.Fatalf("expected concurrent second probe to be blocked")
	}
	cb.RecordResult(CallOutcome{Succeeded: true, NowNano: probeAt + 10})
	if cb.State() != StateClosed {
		t.Fatalf("expected breaker to close after successful probe")
	}
}

func invokeTestRequest(handler http.Handler, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/v1/ledger", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func assertExpectedGatewayStatus(t *testing.T, handler http.Handler, tc expectedStatusCase) *httptest.ResponseRecorder {
	t.Helper()
	rec := invokeTestRequest(handler, tc.token)
	if rec.Code != tc.want {
		t.Fatalf("expected status %d, got %d", tc.want, rec.Code)
	}
	return rec
}

func buildMiddlewareHarness(nowTime *time.Time, failNext *atomic.Bool) http.Handler {
	key := testEnvelopeKey()
	exporter := NewRingSpanExporter(8)
	return WrapTenantHandler(GatewayConfig{
		Key: key, RequiredMask: 1, Exporter: exporter, Clock: func() time.Time { return *nowTime },
		Limiter: NewTenantLimiter(BucketConfig{Capacity: 1, RefillPerSecond: 1, MaxTenants: 8}),
		Breaker: NewCircuitBreaker(BreakerConfig{FailureThreshold: 1, CooldownNano: int64(30 * time.Second)}),
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failNext.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
}

func TestTraceparentRejectsAllZeroAndInvalidVersion(t *testing.T) {
	invalid := []string{
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"short",
	}
	for _, hdr := range invalid {
		if _, err := ParseTraceparent(hdr); err == nil {
			t.Fatalf("expected ParseTraceparent to reject %q", hdr)
		}
	}
}

func TestTraceparentPropagatesChildSpanAndRingBuffer(t *testing.T) {
	valid := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	ctx, err := ParseTraceparent(valid)
	if err != nil {
		t.Fatalf("unexpected parse failure: %v", err)
	}
	if !ctx.Sampled {
		t.Fatalf("expected sampled trace flag to be true")
	}
	child, err := NewChildSpan(ChildSpanRequest{Parent: ctx, Operation: "GET /invoices"})
	if err != nil {
		t.Fatalf("child span generation failed: %v", err)
	}
	if child.SpanID == ctx.ParentSpanID {
		t.Fatalf("child span id reused parent id %q", child.SpanID)
	}
	exporter := NewRingSpanExporter(2)
	exporter.Record(SpanRecord{Operation: "first"})
	exporter.Record(SpanRecord{Operation: "second"})
	exporter.Record(child)
	assertSnapshotOrder(t, exporter, child.SpanID)
}

func TestEnvelopeSealVerifyTamperAndExpiry(t *testing.T) {
	key := testEnvelopeKey()
	token, err := SealTenantToken(key, TenantClaims{TenantUUID: testTenantUUID, ScopeMask: 0x05, ExpiresUnix: 2000})
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}
	claims, err := VerifyTenantToken(token, VerifyContext{Key: key, NowUnix: 1500, RequiredMask: 0x04})
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if claims.TenantUUID != testTenantUUID {
		t.Fatalf("tenant mismatch: got %q", claims.TenantUUID)
	}
	tampered := "A" + token[1:]
	if _, err := VerifyTenantToken(tampered, VerifyContext{Key: key, NowUnix: 1500, RequiredMask: 0x01}); err == nil {
		t.Fatalf("expected tampered envelope rejection")
	}
	if _, err := VerifyTenantToken(token, VerifyContext{Key: key, NowUnix: 2000, RequiredMask: 0x01}); err != ErrExpiredToken {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
	if _, err := VerifyTenantToken(token, VerifyContext{Key: key, NowUnix: 1500, RequiredMask: 0x08}); err != ErrInsufficientScope {
		t.Fatalf("expected ErrInsufficientScope, got %v", err)
	}
}

func TestTenantLimiterConcurrentGoroutines(t *testing.T) {
	limiter := NewTenantLimiter(BucketConfig{Capacity: 12, RefillPerSecond: 0.001, MaxTenants: 4})
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if limiter.Allow(AllowRequest{TenantID: "t-1", NowNano: int64(1000 + idx)}) {
				allowed.Add(1)
			}
		}(g)
	}
	wg.Wait()
	if got := allowed.Load(); got != 12 {
		t.Fatalf("expected exact capacity 12 approvals under race, got %d", got)
	}
	for i := 0; i < 6; i++ {
		_ = limiter.Allow(AllowRequest{TenantID: string(rune('a' + i)), NowNano: int64(2000 + i)})
	}
	if limiter.BucketCount() > 4 {
		t.Fatalf("expected bounded tenant map <= 4, got %d", limiter.BucketCount())
	}
}

func TestCircuitBreakerOpenAndHalfOpenRecovery(t *testing.T) {
	cb := NewCircuitBreaker(BreakerConfig{FailureThreshold: 2, CooldownNano: int64(5 * time.Second)})
	cb.RecordResult(CallOutcome{Succeeded: false, NowNano: 100})
	cb.RecordResult(CallOutcome{Succeeded: false, NowNano: 200})
	assertBreakerTransitions(t, cb)
}

func TestMiddlewareAndPostgresTenantGuardEndToEnd(t *testing.T) {
	if _, err := BuildPostgresTenantSQL("550e8400'; DROP TABLE users;--"); err == nil {
		t.Fatalf("expected SQL injection string rejection")
	}
	nowTime := time.Unix(1700000000, 0).UTC()
	var failNext atomic.Bool
	handler := buildMiddlewareHarness(&nowTime, &failNext)
	token, _ := SealTenantToken(testEnvelopeKey(), TenantClaims{TenantUUID: testTenantUUID, ScopeMask: 1, ExpiresUnix: 1700000600})

	assertExpectedGatewayStatus(t, handler, expectedStatusCase{token: "", want: http.StatusUnauthorized})
	recOK := assertExpectedGatewayStatus(t, handler, expectedStatusCase{token: token, want: http.StatusOK})
	if !strings.Contains(recOK.Header().Get("X-Postgres-Local-Guard"), testTenantUUID) {
		t.Fatalf("missing postgres guard header: %q", recOK.Header().Get("X-Postgres-Local-Guard"))
	}
	assertExpectedGatewayStatus(t, handler, expectedStatusCase{token: token, want: http.StatusTooManyRequests})

	nowTime = nowTime.Add(2 * time.Second)
	failNext.Store(true)
	assertExpectedGatewayStatus(t, handler, expectedStatusCase{token: token, want: http.StatusInternalServerError})
	assertExpectedGatewayStatus(t, handler, expectedStatusCase{token: token, want: http.StatusServiceUnavailable})
}
