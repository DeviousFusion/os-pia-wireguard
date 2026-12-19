PYTHON ?= python3
PHP ?= php
OPNSENSE_PLUGINS_DIR ?= /tmp/opnsense-plugins
PLUGIN_PHP ?= 83
PLUGIN_PYTHON ?= 311

.PHONY: all check lint test build clean

all: check

check: lint test

lint:
	@echo ">>> Checking Python syntax..."
	@$(PYTHON) -m py_compile \
		net/pia-wireguard/src/opnsense/scripts/OPNsense/PIAWireguard/pia_wireguard.py \
		net/pia-wireguard/src/opnsense/scripts/OPNsense/PIAWireguard/list_regions.py \
		net/pia-wireguard/src/opnsense/scripts/OPNsense/PIAWireguard/status.py
	@echo ">>> Checking shell script syntax..."
	@sh -n install.sh
	@sh -n net/pia-wireguard/src/etc/rc.d/piawireguard
	@sh -n net/pia-wireguard/src/opnsense/scripts/OPNsense/PIAWireguard/setup.sh
	@echo ">>> Checking PHP syntax (if php is installed)..."
	@if command -v $(PHP) >/dev/null 2>&1; then \
		find net/pia-wireguard/src -type f \( -name '*.php' -o -name '*.inc' \) -print0 \
			| xargs -0 -n1 $(PHP) -l; \
	else \
		echo "    php not found locally; skipping php -l (runs in GitHub Actions CI)"; \
	fi

test:
	@echo ">>> Running unit and plugin integrity tests..."
	@$(PYTHON) -m unittest discover -s tests -v

build:
	@if [ "$$(uname -s)" != "FreeBSD" ]; then \
		echo "Error: 'make build' requires FreeBSD (pkg + opnsense/plugins). Use GitHub Actions workflow 'CI' or 'Build FreeBSD Package' to build on FreeBSD." >&2; \
		exit 1; \
	fi
	@if [ ! -d "$(OPNSENSE_PLUGINS_DIR)/Mk" ]; then \
		git clone --depth 1 https://github.com/opnsense/plugins.git "$(OPNSENSE_PLUGINS_DIR)"; \
	fi
	@rm -rf "$(OPNSENSE_PLUGINS_DIR)/net/pia-wireguard"
	@mkdir -p "$(OPNSENSE_PLUGINS_DIR)/net/pia-wireguard"
	@cp -R net/pia-wireguard/. "$(OPNSENSE_PLUGINS_DIR)/net/pia-wireguard/"
	@make -C "$(OPNSENSE_PLUGINS_DIR)/net/pia-wireguard" PLUGIN_PHP=$(PLUGIN_PHP) PLUGIN_PYTHON=$(PLUGIN_PYTHON) package
	@mkdir -p dist
	@rm -f dist/*.pkg dist/SHA256SUMS
	@cp "$(OPNSENSE_PLUGINS_DIR)/net/pia-wireguard/work/pkg/"*.pkg dist/
	@(cd dist && sha256 *.pkg > SHA256SUMS)
	@echo ">>> Package built:"
	@ls -la dist/

clean:
	@rm -rf dist net/pia-wireguard/work
	@find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
