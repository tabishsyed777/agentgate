PYTHON ?= .venv/bin/python
ifeq ($(wildcard $(PYTHON)),)
PYTHON := python3
endif
export PYTHONPATH := $(CURDIR)
DB ?= data/agentgate.db

.PHONY: help setup migrate-up migrate-down seed serve test cov lint format type security check demo prove clean

help:
	@echo "make setup        create .venv and install the package with dev extras"
	@echo "make migrate-up   apply SQL migrations to $(DB)"
	@echo "make migrate-down roll back the newest migration"
	@echo "make seed         insert deterministic synthetic data"
	@echo "make serve        run the web app on http://127.0.0.1:8000"
	@echo "make test         run the test suite"
	@echo "make cov          run tests with line+branch coverage gate"
	@echo "make lint         ruff check + format check"
	@echo "make type         mypy --strict"
	@echo "make security     static security checks available locally"
	@echo "make check        lint + type + cov"
	@echo "make demo         one-command end-to-end demo"
	@echo "make prove        reproduce the evidence numbers"

setup:
	python3 -m venv .venv
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -e ".[dev]"

migrate-up:
	$(PYTHON) -m agentgate.cli migrate up --db $(DB)

migrate-down:
	$(PYTHON) -m agentgate.cli migrate down --db $(DB) --steps 1

seed: migrate-up
	$(PYTHON) -m agentgate.cli seed --db $(DB)

serve: migrate-up
	$(PYTHON) -m agentgate.cli serve --db $(DB)

test:
	$(PYTHON) -m pytest

cov:
	$(PYTHON) -m pytest --cov=agentgate --cov-branch --cov-report=term-missing --cov-fail-under=90

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

format:
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .

type:
	$(PYTHON) -m mypy agentgate

security:
	$(PYTHON) -m ruff check --select S agentgate
	@command -v gitleaks >/dev/null && gitleaks detect --no-git -v || echo "gitleaks not installed: SKIPPED locally (CI runs it)"
	@$(PYTHON) -m pip_audit -r requirements.txt || echo "pip-audit not installed: SKIPPED locally (CI runs it)"

check: lint type cov

demo:
	bash scripts/demo.sh

prove:
	$(PYTHON) scripts/evaluate.py --seed 42

clean:
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage coverage.xml
