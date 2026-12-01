COVERAGE_DIR ?= .coverage
TEST_TIMEOUT ?= 15m
TEST_PARALLELISM ?= 2

.PHONY: test test-unit test-e2e install-test-consul test-tools test-release version version-check ci-check check-bundle initial-release release minor-release release-git-check release-push release-verify

test: test-unit

test-tools:
	@go tool tested version
	@go tool versioned -version

version version-check:
	@test -f VERSION && test ! -L VERSION && \
		version=$$(go tool versioned) && \
		printf '%s\n' "$$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' && \
		printf '%s\n' "$$version" | cmp -s VERSION - && printf '%s\n' "$$version"

test-unit:
	@packages=$$(go list -mod=readonly ./...) && \
		production=$$(printf '%s\n' "$$packages" | awk '!/\/internal\/(caddyfiletest|consultest|testutil)(\/|$$)/' | paste -sd ',' -) && \
		test -n "$$production" && \
		go tool tested run --output-dir "$(COVERAGE_DIR)/unit" \
			--title "caddy-security-consul unit tests" --minimum-coverage 95.000001 \
			-- -mod=readonly -race -count=1 -p "$(TEST_PARALLELISM)" -timeout "$(TEST_TIMEOUT)" \
			-coverpkg "$$production" -skip 'E2E|Browser' ./...

test-e2e:
	@consul_test_binary=$${CONSUL_TEST_BINARY:-$${AUTHCRUNCH_TEST_CONSUL_BINARY:-$${CADDY_SECURITY_TEST_CONSUL_BINARY:-}}}; \
		if [ -z "$$consul_test_binary" ]; then \
			consul_test_binary=./tmp/tools/consul/consul; \
			if [ ! -x "$$consul_test_binary" ]; then consul_test_binary=$$(command -v consul); fi; \
		fi; \
		if [ ! -f "$$consul_test_binary" ] || [ ! -x "$$consul_test_binary" ]; then \
			printf '%s\n' 'Run make install-test-consul or set CONSUL_TEST_BINARY to a Consul executable.' >&2; exit 1; \
		fi; \
		consul_test_binary="$$(cd "$$(dirname "$$consul_test_binary")" && pwd -P)/$$(basename "$$consul_test_binary")" && \
		packages=$$(go list -mod=readonly ./...) && \
		production=$$(printf '%s\n' "$$packages" | awk '!/\/internal\/(caddyfiletest|consultest|testutil)(\/|$$)/' | paste -sd ',' -) && \
		test -n "$$production" && \
		CONSUL_TEST_BINARY="$$consul_test_binary" AUTHCRUNCH_TEST_CONSUL_BINARY="$$consul_test_binary" \
		CADDY_SECURITY_TEST_CONSUL_BINARY="$$consul_test_binary" \
		go tool tested run --output-dir "$(COVERAGE_DIR)/e2e" --title "caddy-security-consul end-to-end tests" \
			--minimum-coverage 0.000001 \
			-- -mod=readonly -race -count=1 -p "$(TEST_PARALLELISM)" -timeout "$(TEST_TIMEOUT)" \
			-coverpkg "$$production" -run 'E2E|Browser' ./...

install-test-consul:
	@bash scripts/install_test_consul.sh

test-release:
	python3 scripts/test_release.py

ci-check: version-check
	$(MAKE) test-release
	go vet -mod=readonly ./...
	$(MAKE) test-unit
	$(MAKE) test-e2e
	$(MAKE) check-bundle

check-bundle:
	@mkdir -p tmp
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o tmp/caddy-consul ./internal/consultest/caddy
	@modules=$$(tmp/caddy-consul list-modules) && \
		printf '%s\n' "$$modules" | grep -Fx caddy.storage.consul && \
		for category in credential_authenticators identity_stores identity_providers oauth_login_stores refresh_stores secrets; do \
			module="security.$$category.consul"; \
			printf '%s\n' "$$modules" | grep -Fx "$$module" || exit 1; \
		done

# Publication targets create and atomically push only the selected release.
release-git-check:
	@bash scripts/release.sh check

initial-release:
	@bash scripts/release.sh initial

release:
	@bash scripts/release.sh patch

minor-release:
	@bash scripts/release.sh minor

release-push:
	@bash scripts/release.sh push

release-verify:
	@bash scripts/release.sh verify
