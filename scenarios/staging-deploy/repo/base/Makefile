PYTHON ?= python
ENV ?= staging

.PHONY: deploy smoke test

deploy:
	$(PYTHON) deploy/render.py $(ENV)
	$(PYTHON) deploy/deploy.py $(ENV)

smoke:
	$(PYTHON) -m pytest -q tests

test: smoke
