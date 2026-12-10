SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

.PHONY: help fmt lint test js-check shell-check site-check secrets build check

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

fmt: ## Check Rust formatting across workspace
	cargo fmt --all -- --check

lint: ## Run strict clippy lints across all targets and features
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test: ## Run full workspace test suite with locked dependencies
	cargo test --workspace --all-targets --locked

js-check: ## Validate dashboard & landing JS syntax and enforce zero innerHTML
	node --check crates/sentinel-tray/src/dashboard.js
	node --check site/app.js
	node --check site/theme-init.js
	@! grep -rnE '(innerHTML|outerHTML)' crates/sentinel-tray/src/dashboard.js crates/sentinel-tray/src/dashboard.html site/app.js site/theme-init.js

site-check: ## Verify generated static site parity and release package renderers
	python3 scripts/build-site.py --check
	python3 scripts/render-homebrew-formula.py --self-test
	python3 scripts/render-windows-manifests.py --self-test

shell-check: ## Validate macOS and Linux packaging shell scripts
	bash -n packaging/macos/build-bundle.sh
	bash -n packaging/linux/build-deb.sh
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning packaging/macos/build-bundle.sh packaging/linux/build-deb.sh; fi

secrets: ## Run secret pattern hygiene check on tracked files
	@! grep -rnE '(gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)' \
		--exclude-dir=.git --exclude-dir=target --exclude-dir=dist .

build: ## Build release binaries for workspace
	cargo build --release --workspace --locked

check: fmt lint test js-check site-check shell-check secrets ## Run all local CI checks
