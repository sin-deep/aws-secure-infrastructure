# VENV lives outside the project tree. Override it on the command line:
#   make VENV=/home/claude/venvs/aws-secure-infrastructure test
VENV ?= $(HOME)/.venvs/aws-secure-infrastructure
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
PYTEST := $(VENV)/bin/pytest
RUFF := $(VENV)/bin/ruff

.PHONY: help install install-dev test lint format fmt-check scan-example run tf-fmt tf-validate checkov clean

help:
	@echo "install       create venv and install runtime dependencies"
	@echo "install-dev   install dev tools (pytest, ruff, checkov, playwright)"
	@echo "test          run the pytest suite"
	@echo "lint          ruff check"
	@echo "format        ruff format"
	@echo "run           start the web console on 127.0.0.1:8000"
	@echo "scan-example  scan the sample plan and write reports to data/reports"
	@echo "tf-fmt        terraform fmt -check (needs terraform on PATH)"
	@echo "tf-validate   terraform init -backend=false and validate per module"
	@echo "checkov       run checkov against modules/ and envs/"

$(PY):
	python3 -m venv $(VENV)

install: $(PY)
	$(PIP) install -q -r requirements.txt
	$(PIP) install -q -e . --no-deps

install-dev: install
	$(PIP) install -q -r requirements-dev.txt

test:
	$(PYTEST)

lint:
	$(RUFF) check --no-cache .

format:
	$(RUFF) format --no-cache .
	$(RUFF) check --no-cache --fix .

fmt-check:
	$(RUFF) format --check --no-cache .

run:
	PYTHONPATH=. $(PY) -m aegis serve --host 127.0.0.1 --port 8000

scan-example:
	PYTHONPATH=. $(PY) -m aegis scan tests/fixtures/plan_insecure.json --out data/reports

tf-fmt:
	terraform fmt -check -recursive modules envs

tf-validate:
	@for d in modules/network modules/kms modules/security-baseline modules/iam modules/app-platform envs/dev envs/prod; do \
		echo "== $$d"; (cd $$d && terraform init -backend=false -input=false >/dev/null && terraform validate) || exit 1; \
	done

checkov:
	$(VENV)/bin/checkov -d modules -d envs --config-file .checkov.yaml

clean:
	rm -rf .pytest_cache .ruff_cache data/reports build dist *.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
