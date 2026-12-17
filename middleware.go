package gateway

import (
	"net/http"
	"strings"
	"time"
)

// GatewayConfig defines cryptographic keys, scope gates, resilience controls, and span export.
type GatewayConfig struct {
	Key          EnvelopeKey
	RequiredMask uint32
	Limiter      *TenantLimiter
	Breaker      *CircuitBreaker
	Exporter     *RingSpanExporter
	Clock        func() time.Time
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

type tenantHandler struct {
	cfg  GatewayConfig
	next http.Handler
}

type admittedContext struct {
	tenantUUID string
	pgSQL      string
	parentSpan SpanContext
	childSpan  SpanRecord
	startedAt  time.Time
}

// BuildPostgresTenantSQL produces a canonical SET LOCAL statement safe against SQL injection
// because canonical UUID parsing admits strictly lowercase hex digits and fixed hyphens.
func BuildPostgresTenantSQL(tenantUUID string) (string, error) {
	uuidBytes, err := parseCanonicalUUIDBytes(tenantUUID)
	if err != nil {
		return "", err
	}
	canonical := formatCanonicalUUID(uuidBytes[:])
	return "SET LOCAL app.current_tenant = '" + canonical + "'", nil
}

func extractBearerToken(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(raw) <= len(prefix) || !strings.HasPrefix(raw, prefix) {
		return "", false
	}
	token := strings.TrimSpace(raw[len(prefix):])
	return token, token != ""
}

func resolveIncomingSpan(r *http.Request) (SpanContext, error) {
	header := strings.TrimSpace(r.Header.Get("Traceparent"))
	if header != "" {
		parsed, err := ParseTraceparent(header)
		if err == nil {
			return parsed, nil
		}
	}
	return NewRootSpanContext()
}

func resolveNow(cfg GatewayConfig) time.Time {
	if cfg.Clock != nil {
		return cfg.Clock()
	}
	return time.Now().UTC()
}

func recordCompletedSpan(exporter *RingSpanExporter, rec SpanRecord) {
	if exporter == nil {
		return
	}
	exporter.Record(rec)
}

func authenticateRequest(cfg GatewayConfig, r *http.Request) (TenantClaims, bool) {
	token, ok := extractBearerToken(r)
	if !ok {
		return TenantClaims{}, false
	}
	claims, err := VerifyTenantToken(token, VerifyContext{
		Key:          cfg.Key,
		NowUnix:      resolveNow(cfg).Unix(),
		RequiredMask: cfg.RequiredMask,
	})
	if err != nil {
		return TenantClaims{}, false
	}
	return claims, true
}

func isBreakerOpen(cfg GatewayConfig, now time.Time) bool {
	if cfg.Breaker == nil {
		return false
	}
	return !cfg.Breaker.Allow(now.UnixNano())
}

func isTenantRateLimited(cfg GatewayConfig, tenantUUID string) bool {
	if cfg.Limiter == nil {
		return false
	}
	return !cfg.Limiter.Allow(AllowRequest{
		TenantID: tenantUUID,
		NowNano:  resolveNow(cfg).UnixNano(),
	})
}

func (h *tenantHandler) admitRequest(w http.ResponseWriter, r *http.Request) (admittedContext, bool) {
	now := resolveNow(h.cfg)
	if isBreakerOpen(h.cfg, now) {
		http.Error(w, "upstream circuit open", http.StatusServiceUnavailable)
		return admittedContext{}, false
	}
	claims, ok := authenticateRequest(h.cfg, r)
	if !ok {
		http.Error(w, "unauthorized tenant envelope", http.StatusUnauthorized)
		return admittedContext{}, false
	}
	if isTenantRateLimited(h.cfg, claims.TenantUUID) {
		http.Error(w, "tenant rate limit exceeded", http.StatusTooManyRequests)
		return admittedContext{}, false
	}
	return h.buildSpanContext(w, struct {
		req        *http.Request
		tenantUUID string
		startedAt  time.Time
	}{req: r, tenantUUID: claims.TenantUUID, startedAt: now})
}

func (h *tenantHandler) buildSpanContext(w http.ResponseWriter, req struct {
	req        *http.Request
	tenantUUID string
	startedAt  time.Time
}) (admittedContext, bool) {
	pgSQL, err := BuildPostgresTenantSQL(req.tenantUUID)
	if err != nil {
		http.Error(w, "invalid tenant boundary", http.StatusForbidden)
		return admittedContext{}, false
	}
	parentSpan, err := resolveIncomingSpan(req.req)
	if err != nil {
		http.Error(w, "trace context failure", http.StatusInternalServerError)
		return admittedContext{}, false
	}
	op := req.req.Method + " " + req.req.URL.Path
	childSpan, err := NewChildSpan(ChildSpanRequest{Parent: parentSpan, Operation: op})
	if err != nil {
		http.Error(w, "span allocation failure", http.StatusInternalServerError)
		return admittedContext{}, false
	}
	childSpan.TenantUUID = req.tenantUUID
	return admittedContext{
		tenantUUID: req.tenantUUID,
		pgSQL:      pgSQL,
		parentSpan: parentSpan,
		childSpan:  childSpan,
		startedAt:  req.startedAt,
	}, true
}

func (h *tenantHandler) recordOutcome(start time.Time, rec SpanRecord) {
	nowNano := resolveNow(h.cfg).UnixNano()
	if h.cfg.Breaker != nil {
		h.cfg.Breaker.RecordResult(CallOutcome{
			Succeeded: rec.StatusCode < http.StatusInternalServerError,
			NowNano:   nowNano,
		})
	}
	rec.DurationNano = nowNano - start.UnixNano()
	recordCompletedSpan(h.cfg.Exporter, rec)
}

func (h *tenantHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	admitted, ok := h.admitRequest(w, r)
	if !ok {
		return
	}
	outboundSpan := admitted.parentSpan
	outboundSpan.ParentSpanID = admitted.childSpan.SpanID
	w.Header().Set("X-Tenant-ID", admitted.tenantUUID)
	w.Header().Set("X-Postgres-Local-Guard", admitted.pgSQL)
	w.Header().Set("Traceparent", FormatTraceparent(outboundSpan))

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	h.next.ServeHTTP(rec, r)
	admitted.childSpan.StatusCode = rec.status
	h.recordOutcome(admitted.startedAt, admitted.childSpan)
}

// WrapTenantHandler wraps an HTTP handler with fail-closed auth, rate limiting, and tracing.
func WrapTenantHandler(cfg GatewayConfig, next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return &tenantHandler{cfg: cfg, next: next}
}
