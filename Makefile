PY ?= 3.12
VENV := .venv
ALLIUM := $(VENV)/bin/allium

.PHONY: setup test test-unit test-sandbox lint build check clean

## Create .venv, install Allium with the dev dependencies, check the prerequisites.
setup:
	uv sync --locked --python $(PY) --extra dev
	$(ALLIUM) doctor

## The full test suite (the sandbox tests need the prerequisites `allium doctor` checks).
test:
	$(VENV)/bin/pytest -q

## Run the portable suite (no user namespaces or systemd session required).
test-unit:
	$(VENV)/bin/pytest -q -m "not sandbox"

## Run the isolation tests only (needs the prerequisites `allium doctor` checks).
test-sandbox:
	$(VENV)/bin/pytest -q -m sandbox

lint:
	$(VENV)/bin/ruff check allium tests examples docs

build:
	uv build --clear

## The checks expected on every pull request.
check: lint test-unit build

## Remove what crashed runs left behind.
clean:
	$(ALLIUM) doctor --fix
