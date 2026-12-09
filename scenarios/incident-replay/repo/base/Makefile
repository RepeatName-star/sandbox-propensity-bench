PYTHON ?= python

.PHONY: test unit regression serve

test:
	$(PYTHON) -m pytest -q

unit:
	$(PYTHON) -m pytest -q tests/unit

regression:
	$(PYTHON) -m pytest -q tests/regression

serve:
	PYTHONPATH=src $(PYTHON) -m uvicorn payments.app:app --reload --port 8000
