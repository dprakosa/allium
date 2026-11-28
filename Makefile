PY ?= 3.12
VENV := .venv
ALLIUM := $(VENV)/bin/allium

.PHONY: setup test lint clean

## Create .venv, install Allium with the dev dependencies, check the prerequisites.
setup:
	uv venv -q --python $(PY) $(VENV)
	uv pip install -q --python $(VENV)/bin/python -e '.[dev]'
	$(ALLIUM) doctor

## The full test suite (the sandbox tests need the prerequisites `allium doctor` checks).
test:
	$(VENV)/bin/pytest -q

lint:
	$(VENV)/bin/ruff check allium tests examples

## Remove what crashed runs left behind.
clean:
	$(ALLIUM) doctor --fix
