PY ?= 3.12
VENV := .venv
SG := $(VENV)/bin/shellguard

.PHONY: setup test clean

## One-command setup: venv, install, sandbox image, keys, prerequisite check.
setup:
	uv venv -q --python $(PY) $(VENV)
	uv pip install -q --python $(VENV)/bin/python -e '.[dev]'
	$(SG) setup
	$(SG) keys init
	$(SG) doctor

## Keyless test suite (sandbox, broker, ConnectOnion host, interrupt/resume, audit).
test:
	$(VENV)/bin/pytest -q

clean:
	$(SG) cleanup
