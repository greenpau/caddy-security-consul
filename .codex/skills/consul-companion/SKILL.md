---
name: consul-companion
description: Maintain the Caddy Security Consul adapters, preserved module IDs and Caddyfile grammar, storage borrowing, and native acceptance tests.
---

# Caddy Consul companion

Use the root package to register the six Consul security modules and
`caddy.storage.consul`. Each category owns its adapter in `plugins/`.
Preserve the existing Caddyfile grammar, native JSON field names, and
module IDs when moving or refactoring an adapter. Delegate semantic backend
configuration and its literal values to the Go Consul module.

Provisioning borrows the ready `github.com/pteich/caddy-tlsconsul` client
and captures the prefix and AES key for detached factories. Keep the
Caddy storage type check at this boundary. Logical handles belong to
their runtime owners and retire after admitted requests drain. Secret
resolution reads a candidate snapshot for each provision or reload.
Keep failed candidates isolated from a serving app across all adapters.

Keep module ID, declared name, selected provider namespace, and persistent
storage prefix distinct. Preserve the root state dependencies for managed
refresh and the browser binding for tickets and upstream OAuth callbacks.
Configuration secret snapshots refresh on successful reload. API-key
checks retain their fresh, realm-bound behavior without a reload.

Use the adapter tests for exact Caddyfile-to-JSON output and malformed
statements. Verify TLS, token and identity behavior, and storage lifecycle
through the assembled Caddy binary and real Consul. Follow the
[developer guide](../../../DEVELOPER.md) for unit and E2E coverage, the build
check, and release rehearsals. See the [user guide](../../../USER_GUIDE.md)
for deployment instructions.

Keep the Caddy fixture entrypoint under `internal/consultest/caddy` so
`go mod tidy` includes its standard Caddy module dependencies. The E2E
tests and bundle check compile this fixture with read-only manifests.
After changing dependency pins, run the complete gate with `GOWORK=off`.
Check `go version -m tmp/caddy-consul` for the selected Caddy, Caddy
Security, AuthCrunch, and Go Consul backend versions.
