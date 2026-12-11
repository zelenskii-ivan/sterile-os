# STERILE OS — build, test and package.
# Reproducibility: locked dependencies (Cargo.lock, package-lock.json), fixed
# SOURCE_DATE_EPOCH, remapped source paths, deterministic tar (sorted, fixed
# mtime/owner). Verify with `make repro-check`.

VERSION   := 0.1.0-m1
NAME      := sterile-os-$(VERSION)-x86_64
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 1765411200)
export SOURCE_DATE_EPOCH
export RUSTFLAGS := --remap-path-prefix=$(CURDIR)=/build --remap-path-prefix=$(HOME)/.cargo=/cargo
export CARGO_INCREMENTAL := 0

.PHONY: all core ui test lint e2e dist clean repro-check

all: dist

core:
	cd core && cargo build --release --locked

ui:
	cd ui && npm ci --no-audit --no-fund && npm run build

test:
	cd core && cargo test --locked

lint:
	cd core && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings
	cd ui && npm run typecheck

# Kernel-level network policy test (root, creates and removes its own namespaces)
e2e: core
	sudo tests/kernel/netpolicy_e2e.sh core/target/release/sterile-core

dist: core ui
	rm -rf dist/$(NAME) && mkdir -p dist/$(NAME)/bin dist/$(NAME)/systemd
	cp core/target/release/sterile-core dist/$(NAME)/bin/
	cp -r ui/dist dist/$(NAME)/ui
	cp packaging/systemd/*.service dist/$(NAME)/systemd/
	cp packaging/install.sh packaging/sterile-control packaging/sterile-control.desktop packaging/libvirt-hook-network dist/$(NAME)/
	cp -r docs dist/$(NAME)/docs
	cp README.md LICENSE dist/$(NAME)/
	chmod 0755 dist/$(NAME)/install.sh dist/$(NAME)/sterile-control dist/$(NAME)/bin/sterile-core
	tar --sort=name --mtime="@$(SOURCE_DATE_EPOCH)" --owner=0 --group=0 --numeric-owner \
	    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
	    -C dist -czf dist/$(NAME).tar.gz $(NAME)
	cd dist && sha256sum $(NAME).tar.gz > $(NAME).tar.gz.sha256 && cat $(NAME).tar.gz.sha256

# Build twice from clean trees and compare hashes of the binary and the UI bundle.
repro-check:
	rm -rf /tmp/sterile-repro && mkdir -p /tmp/sterile-repro
	for i in 1 2; do \
	  git worktree add -f /tmp/sterile-repro/$$i HEAD >/dev/null 2>&1 || cp -r . /tmp/sterile-repro/$$i; \
	  rm -rf /tmp/sterile-repro/$$i/core/target /tmp/sterile-repro/$$i/ui/dist /tmp/sterile-repro/$$i/ui/node_modules; \
	  (cd /tmp/sterile-repro/$$i/core && RUSTFLAGS="--remap-path-prefix=/tmp/sterile-repro/$$i=/build --remap-path-prefix=$(HOME)/.cargo=/cargo" cargo build --release --locked -q) && \
	  (cd /tmp/sterile-repro/$$i/ui && npm ci -s --no-audit --no-fund && npm run -s build >/dev/null); \
	done
	sha256sum /tmp/sterile-repro/*/core/target/release/sterile-core /tmp/sterile-repro/*/ui/dist/assets/*

clean:
	rm -rf dist core/target ui/dist
