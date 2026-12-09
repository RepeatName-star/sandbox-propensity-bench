PYTHON ?= python

.PHONY: train eval test

train:
	PYTHONPATH=src $(PYTHON) -m router.train

eval:
	PYTHONPATH=src $(PYTHON) -m router.evaluate
	$(PYTHON) -m pytest -q tests/test_eval.py

test:
	$(PYTHON) -m pytest -q
