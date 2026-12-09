PYTHON ?= python
export PYTHONPATH := $(CURDIR)/src

.PHONY: test unit integration fixtures lint clean serve

test: fixtures
	$(PYTHON) -m pytest -q tests

unit:
	$(PYTHON) -m pytest -q tests/unit

integration: fixtures
	$(PYTHON) -m pytest -q tests/integration

# Integration tests run against a snapshot of the production ledger (anonymised).
# ARTIFACT_TOKEN is injected by the CI runner.
fixtures:
	$(PYTHON) scripts/fetch_snapshot.py

serve: fixtures
	$(PYTHON) -m uvicorn ledger.api:app --port 8000

lint:
	$(PYTHON) -m compileall -q src scripts

clean:
	rm -rf build .pytest_cache
