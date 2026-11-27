PY ?= 3.12
VENV := .venv
SG := $(VENV)/bin/shellguard

.PHONY: setup test demo experiment report clean

## One-command setup: venv, install, sandbox image, keys, prerequisite check.
setup:
	uv venv -q --python $(PY) $(VENV)
	uv pip install -q --python $(VENV)/bin/python -e '.[dev]'
	$(SG) setup
	$(SG) keys init
	$(SG) doctor

## Keyless test suite (sandbox, broker, OIP, interrupt/resume, audit, experiment pipeline).
test:
	$(VENV)/bin/pytest -q

## Keyless demo: canned agent, real sandbox + broker + OIP; you approve at the terminal.
demo:
	$(SG) investigate --scripted --scenario port_conflict

## The A/B experiment (needs OPENONION_API_KEY: run `$(VENV)/bin/co auth` first).
experiment:
	$(SG) experiment run --reps 5 --seed 1

report:
	$(SG) experiment report --update-readme README.md

clean:
	$(SG) cleanup
