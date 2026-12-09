# ============================================
# BLUE-BEAR-V1 - Makefile
# ============================================

PYTHON       ?= python3
VENV_DIR     ?= .venv
PIP          := $(VENV_DIR)/bin/pip
PY           := $(VENV_DIR)/bin/python
APP          := blue_bear_v1.py
DOCKER_IMAGE := blue-bear-v1
DOCKER_TAG   ?= latest

.PHONY: help install install-system venv deps check run test clean \
        docker-build docker-run docker-stop docker-logs docker-shell \
        compose-up compose-down compose-logs lint format

help:  ## Show this help
	@echo "BLUE-BEAR-V1 - Make Targets"
	@echo "==========================="
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

install: install-system venv deps check  ## Full install

install-system:  ## Install OS-level dependencies
	@echo "[+] Installing system packages (needs sudo)"
	@sudo bash -c 'if command -v apt-get >/dev/null; then \
		apt-get update -qq && apt-get install -y curl wget nmap netcat-openbsd traceroute whois dnsutils tcpdump python3-venv gcc libpcap-dev; \
	elif command -v dnf >/dev/null; then \
		dnf install -y curl wget nmap nmap-ncat traceroute whois bind-utils tcpdump gcc libpcap-devel; \
	elif command -v apk >/dev/null; then \
		apk add --no-cache curl wget nmap netcat-openbsd traceroute whois bind-tools tcpdump python3 py3-pip gcc musl-dev libpcap-dev; \
	else echo "Unknown package manager, skipping"; fi'

venv:  ## Create virtual environment
	@test -d $(VENV_DIR) || $(PYTHON) -m venv $(VENV_DIR)
	@$(PIP) install --quiet --upgrade pip setuptools wheel

deps: venv  ## Install Python dependencies
	@$(PIP) install --quiet -r requirements.txt

check: venv  ## Verify all requirements
	@$(PY) requirements-check.py

run: venv  ## Run the application
	@sudo $(PY) $(APP)

run-cli: venv  ## Run single command via ARGS="..."
	@$(PY) $(APP) --command "$(ARGS)"

run-web: venv  ## Run with web dashboard on PORT (default 5000)
	@$(PY) $(APP) --web --port $(or $(PORT),5000)

test: check  ## Alias for check

clean:  ## Remove venv and caches
	@rm -rf $(VENV_DIR) __pycache__ */__pycache__ .pytest_cache
	@find . -name '*.pyc' -delete 2>/dev/null || true

# ---------------- Docker ----------------

docker-build:  ## Build Docker image
	docker build -t $(DOCKER_IMAGE):$(DOCKER_TAG) .

docker-run:  ## Run Docker container (PORT=5000)
	docker run -d --name blue-bear-v1 \
		--cap-add=NET_ADMIN --cap-add=NET_RAW \
		-p $(or $(PORT),5000):5000 \
		-v blue-bear-data:/app/.blue_bear_v1 \
		-v blue-bear-reports:/app/blue_bear_reports \
		$(DOCKER_IMAGE):$(DOCKER_TAG)
	@echo "Web dashboard: http://localhost:$(or $(PORT),5000)"

docker-stop:  ## Stop Docker container
	-docker stop blue-bear-v1 && docker rm blue-bear-v1

docker-logs:  ## Tail Docker logs
	docker logs -f blue-bear-v1

docker-shell:  ## Shell into container
	docker exec -it blue-bear-v1 /bin/bash

compose-up:  ## Start with docker-compose
	docker compose up -d --build

compose-down:  ## Stop docker-compose stack
	docker compose down

compose-logs:  ## Tail compose logs
	docker compose logs -f

lint: venv  ## Lint Python
	@$(PIP) install --quiet flake8
	@$(VENV_DIR)/bin/flake8 --max-line-length=120 $(APP) requirements-check.py || true

format: venv  ## Format Python
	@$(PIP) install --quiet black
	@$(VENV_DIR)/bin/black --line-length=120 $(APP) requirements-check.py
