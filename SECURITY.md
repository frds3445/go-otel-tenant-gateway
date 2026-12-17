# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `main` (Go 1.23) | Yes |

## Scope

This policy covers W3C `traceparent` header parsing, `AES-256-GCM` tenant session sealing and verification, canonical UUID generation for PostgreSQL `SET LOCAL app.current_tenant` session guards, and bounded per-tenant rate limiting and circuit breaking in `go-otel-tenant-gateway`.

## Reporting a Vulnerability

Submit private vulnerability reports via GitHub Private Vulnerability Reporting on this repository, or email `frds3445@gmail.com` / `security@kalopsia.me`. Include the affected Go function, offending input payload or token bytes, and expected fail-closed boundary behavior.

Target initial acknowledgement latency is 48 hours. Please refrain from public disclosure until a fix is merged.
