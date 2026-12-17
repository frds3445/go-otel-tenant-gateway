# Architecture Reference (`go-otel-tenant-gateway`)

## Component Context

`go-otel-tenant-gateway` acts as a fail-closed edge/service shim between untrusted HTTP clients and multi-tenant Go/PostgreSQL backend handlers. It separates cryptographic session verification from database connection pools and upstream failure detection.

```mermaid
flowchart TB
    IN["Inbound HTTP Request"] --> BRK["resilience.go: CircuitBreaker"]
    BRK --> TOK["envelope.go: AES-256-GCM + Mask Check"]
    TOK --> RL["resilience.go: TenantLimiter (sync.Mutex + MaxTenants)"]
    RL --> PG["middleware.go: BuildPostgresTenantSQL"]
    PG --> TR["tracecontext.go: ParseTraceparent / NewChildSpan"]
    TR --> APP["Upstream http.Handler"]
    APP --> REC["tracecontext.go: RingSpanExporter"]
```

## Security & Concurrency Invariants

### 1. W3C Trace Context Propagation (`tracecontext.go`)
* Accepts strictly 55-character `00-<trace-id>-<parent-id>-<flags>` strings with lowercase hex segments.
* Rejects version `ff`, non-`00` versions, and all-zero 16-byte `trace-id` or 8-byte `parent-id` fields.
* Derives fresh 8-byte child span identifiers via `crypto/rand` and formats an updated `Traceparent` response header.
* Bounds retained telemetry spans using a mutex-protected circular buffer (`RingSpanExporter`) without spawning background goroutines.

### 2. Authenticated Binary Envelopes (`envelope.go`)
* Rejects unpadded or malformed Base64URL payloads whose byte length does not equal `12 (nonce) + 28 (claims) + 16 (GCM tag) = 56` bytes.
* Binds ciphertexts to `"go-otel-tenant-gateway:v1"` Additional Authenticated Data (`AAD`) so tokens sealed under shared keys cannot be replayed across other subsystems.
* Requires positive `ExpiresUnix > NowUnix` timestamps and checks `(ScopeMask & RequiredMask) == RequiredMask` after GCM authentication succeeds.

### 3. Per-Tenant Isolation & Circuit Breaking (`resilience.go`, `middleware.go`)
* Invalid caller credentials (`401`) and tenant throttling (`429`) never increment upstream failure counters on `CircuitBreaker`, preventing unauthenticated clients from triggering service-wide `503` lockouts.
* Upstream HTTP status codes `>= 500` record failures; once `FailureThreshold` consecutive failures occur, `CircuitBreaker` transitions to `StateOpen` for `CooldownNano` and admits at most one concurrent probe in `StateHalfOpen`.
* `BuildPostgresTenantSQL` validates canonical UUID structure via byte extraction (`extractUUIDHexChars`) before formatting `SET LOCAL app.current_tenant = '<uuid>'`.
