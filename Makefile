# Build, test, and cross-compile the ServerOS daemon.
#
# Release builds are static musl binaries for linux/amd64 and linux/arm64.
# On macOS install cargo-zigbuild (`brew install zig && cargo install
# cargo-zigbuild`); on Linux the musl targets build natively with
# musl-tools installed.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
CHANNEL ?= dev
PUBKEY  ?=

PANEL_URL ?=
DOCS_URL ?=
# Error reports go here; unset (the default) builds a binary that sends none.
SENTRY_DSN ?=

export SERVEROS_VERSION=$(VERSION)
export SERVEROS_COMMIT=$(COMMIT)
export SERVEROS_CHANNEL=$(CHANNEL)
# Only export what is set: an empty value would override the built-in default.
ifneq ($(PUBKEY),)
export SERVEROS_RELEASE_PUBKEY=$(PUBKEY)
endif
ifneq ($(PANEL_URL),)
export SERVEROS_PANEL_URL=$(PANEL_URL)
endif
ifneq ($(DOCS_URL),)
export SERVEROS_DOCS_URL=$(DOCS_URL)
endif
ifneq ($(SENTRY_DSN),)
export SERVEROS_SENTRY_DSN=$(SENTRY_DSN)
endif

TARGETS := x86_64-unknown-linux-musl aarch64-unknown-linux-musl

.PHONY: build test check clippy fmt release gateway linux-check messy-check e2e-networks e2e-deploys e2e-scaling e2e-multi proxy-configs clean

build:
	cargo build --workspace

test:
	cargo test --workspace

check:
	cargo check --workspace --all-targets

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all

## Static Linux binaries in dist/.
release:
	@mkdir -p dist
	@for t in $(TARGETS); do \
		echo "building $$t"; \
		SERVEROS_TARGET=$$t cargo zigbuild --release --target $$t -p serverosd || exit 1; \
		arch=$$(echo $$t | sed -e 's/x86_64.*/amd64/' -e 's/aarch64.*/arm64/'); \
		cp target/$$t/release/serverosd dist/serverosd-$(VERSION)-linux-$$arch; \
	done
	@cd dist && sha256sum serverosd-$(VERSION)-linux-* > SHA256SUMS && cat SHA256SUMS

## The gateway binary for the current host (release profile).
gateway:
	cargo build --release -p serveros-gateway
	@ls -l target/release/serveros-gateway

## Type-check for Linux from any host, using Docker.
linux-check:
	docker run --rm -v "$(PWD)":/src -v "$(HOME)/.cargo/registry":/usr/local/cargo/registry \
		-w /src -e CARGO_TARGET_DIR=/src/target-linux rust:1-bookworm \
		cargo check --workspace --all-targets

## Run the daemon's discovery against a deliberately messy Linux server
## (tests/fixtures/messy-server) and assert what it must find.
messy-check:
	scripts/messy-server.sh

## Project networks end to end: machines in Docker, each with its own
## dockerd, joined over real WireGuard, through every firewall backend.
## BACKENDS="ufw none" to run only some.
e2e-networks:
	tests/e2e/networks/run.sh $(BACKENDS)

## Deploys end to end: Docker installed by the docker_install job on a
## fresh machine in Docker, then a Dockerfile app, Railpack builds (Node,
## a static site, Flask) and a prebuilt image, each checked over HTTP.
## STORE=classic for Docker's pre-containerd image store.
e2e-deploys:
	tests/e2e/deploys/run.sh

## Scaling end to end: an app behind real Caddy scaled up and down,
## deployed and rolled back under steady load, with every request counted:
## one that fails fails the test.
e2e-scaling:
	tests/e2e/scaling/run.sh

## A scaled app's site, in every mode, loaded in real nginx, Apache, Caddy
## and Traefik in Docker: each proxy's own check, then requests that must
## reach every copy.
proxy-configs:
	tests/e2e/proxy-configs/run.sh

## Copies on other machines end to end: three machines joined over real
## WireGuard, one serving the domain with Caddy and two running copies for
## it, under steady load while copies are added, taken away, moved to a new
## version and one machine is switched off. One failed request fails it.
e2e-multi:
	tests/e2e/multi/run.sh

clean:
	cargo clean
	rm -rf dist target-linux
