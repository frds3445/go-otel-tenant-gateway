# `go-otel-tenant-gateway`

Zero-dependency Go 1.23 HTTP security and observability middleware providing W3C `traceparent` propagation, `AES-256-GCM` binary tenant session envelopes, canonical PostgreSQL `SET LOCAL app.current_tenant` guards, bounded token-bucket rate limiting, and upstream circuit breaking.

```mermaid
flowchart LR
    C["Client HTTP Request"] --> CB["CircuitBreaker.Allow"]
    CB -->|"Open < Cooldown"| R503["503 Service Unavailable"]
    CB -->|"Closed / Probe"| ENV["VerifyTenantToken (AES-256-GCM)"]
    ENV -->|"Invalid / Expired / Mask"| R401["401 Unauthorized"]
    ENV -->|"Valid TenantClaims"| LIM["TenantLimiter.Allow (Bounded LRU Map)"]
    LIM -->|"Exhausted"| R429["429 Too Many Requests"]
    LIM -->|"Admitted"| SQL["BuildPostgresTenantSQL + W3C Traceparent"]
    SQL --> NEXT["Downstream http.Handler"]
    NEXT --> EXP["RingSpanExporter + Breaker.RecordResult"]
```

## Quickstart

Zero external Go module dependencies are required (`go 1.23` standard library only):

```bash
go vet ./...
go test -race -v ./...
```

## Repository Structure

| File | Responsibility |
| :--- | :--- |
| `tracecontext.go` | W3C `traceparent` validator/formatter (`00-<32hex>-<16hex>-<2hex>`), child span generator, and mutex-bounded `RingSpanExporter` |
| `envelope.go` | Fixed-width 28-byte binary tenant claim encoding sealed with random 96-bit nonces and `AES-256-GCM` AAD domain separation |
| `resilience.go` | Concurrency-safe `TenantLimiter` with bounded tenant map eviction and `CircuitBreaker` state machine (`Closed`, `Open`, `HalfOpen`) |
| `middleware.go` | `WrapTenantHandler` middleware and canonical UUID `BuildPostgresTenantSQL` generator |
| `gateway_test.go` | Six unit and `-race` concurrency tests spanning malformed trace headers, token tampering, rate contention, and breaker trips |

## Design & Operational Boundaries

1. **No Unverified JSON Claims:** Tokens pack a 16-byte binary UUID, 32-bit scope bitmask, and big-endian `int64` expiry timestamp (`28` bytes plaintext + `AES-256-GCM`), preventing key-order or prototype ambiguity during verification.
2. **Bounded State Under Adversarial Traffic:** `TenantLimiter` evicts the least-recently-seen tenant key once `MaxTenants` is reached, preventing memory exhaustion when invalid keys churn.
3. **Database Execution Boundary:** `BuildPostgresTenantSQL` emits a validated `SET LOCAL app.current_tenant = '<uuid>'` command string from parsed canonical UUID bytes; callers are expected to execute it inside an explicit database transaction alongside transaction-scoped Row-Level Security policies (`pg-bidirectional-jwt-sync`).

See [ARCHITECTURE.md](./ARCHITECTURE.md) for sequence diagrams and state transition tables, and [SECURITY.md](./SECURITY.md) for coordinated vulnerability disclosure.
