PY ?= 3.12
VENV := .venv
SG := $(VENV)/bin/shellguard

.PHONY: setup test clean

## Venv, install, prerequisite check.
setup:
	uv venv -q --python $(PY) $(VENV)
	uv pip install -q --python $(VENV)/bin/python -e '.[dev]'
	$(SG) doctor

## The full suite (sandbox tests need the prerequisites `shellguard doctor` checks).
test:
	$(VENV)/bin/pytest -q

## Remove what crashed runs left behind.
clean:
	$(SG) doctor --fix
