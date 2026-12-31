.PHONY: install lint test run demo up

install:
	python -m venv .venv && .venv/bin/pip install -e ".[dev]"

lint:
	.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy

test:
	.venv/bin/pytest -q

run:
	.venv/bin/tripwire

demo:
	.venv/bin/tripwire-simulate --users 200 --hours 6

up:
	docker compose up --build -d && docker compose --profile demo run --rm simulator
