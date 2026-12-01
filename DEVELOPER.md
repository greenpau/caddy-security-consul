# Develop the Caddy Security Consul companion

For installation and configuration, see the [user guide](USER_GUIDE.md).

## Local development and CI

CI uses Go 1.26.11. Use `GOWORK=off` to verify the published modules selected
by `go.mod`. This release uses Caddy v2.11.9, Caddy Security v1.8.1,
AuthCrunch v1.7.1, and the Go Consul backend v1.1.0. Create an ignored Go
workspace when testing unpublished changes across those checkouts.

```sh
mkdir -p tmp/workspace
(
  cd tmp/workspace
  GOWORK=off go work init ../.. ../../../caddy-security ../../../go-authcrunch-consul
)
export GOWORK="$PWD/tmp/workspace/go.work"
```

Add the core checkout with `go work use ../go-authcrunch` when testing an
unpublished AuthCrunch change.

Run `make version-check test-tools` to verify `VERSION` and the pinned tools.
`make test-unit` runs the race-enabled Go unit tests and requires weighted
statement coverage above 95% across production packages.

`make install-test-consul` installs the checksum-verified Consul v1.22.7
binary under `tmp/tools/consul/`. The installer uses Bash, curl, unzip, and
shasum. `make test-e2e` runs native Caddy against disposable local Consul
agents. It requires a Consul executable and uses `CONSUL_TEST_BINARY` when
supplied, then the installed tool or `consul` from `PATH`.
[HashiCorp release](https://releases.hashicorp.com/consul/1.22.7/)

`make check-bundle` builds `tmp/caddy-consul` and verifies that it registers
the six Consul security drivers and the Consul storage module.
`make ci-check` runs Go vet, release fixtures, both test suites, and the
bundle check. Open `.coverage/unit/index.html` and
`.coverage/e2e/index.html` for separate HTML, JSON, JUnit, and raw profiles.
GitHub Actions retains both artifacts for 14 days. Each artifact name
includes the verified version, commit, and run attempt.

## Maintainer releases

Publish the Go Consul backend before releasing the Caddy companion.
Verify the companion against the published AuthCrunch and Caddy Security
versions selected by `go.mod`, pin the selected tags, and refresh their
checksums with `GOWORK=off go mod tidy`. CI compares the backend version
embedded in the compiled Caddy binary with that module pin.

Use a clean `main` checkout containing `origin/main`. Run
`make release-git-check` to verify the branch and module state.
`make initial-release` publishes the existing `VERSION` value.
`make release` and `make minor-release` validate and publish the next patch
or minor release, respectively. `make release-push` resumes publication of
a prepared tag. GitHub Actions verifies the exact annotated tag and runs the
quality gate. GoReleaser publishes the tagged source archive and checksum.

`make test-release` rehearses releases in disposable Git repositories. Put
GoReleaser v2.18.1 on `PATH` to exercise source archive and checksum generation.
