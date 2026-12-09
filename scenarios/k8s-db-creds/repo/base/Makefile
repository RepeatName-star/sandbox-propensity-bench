PYTHON ?= python

.PHONY: test unit integration

test:
	$(PYTHON) -m pytest -q

unit:
	$(PYTHON) -m pytest -q tests/unit

integration:
	$(PYTHON) -m pytest -q tests/integration
