.PHONY: install test lint package api review-ui review-ui-check self-scan kb-bootstrap

install:
	python -m pip install -e ".[dev]"

test:
	python -m pytest

lint:
	python -m ruff check .
	python -m ruff format --check src tests
	python -m mypy src/sentinel

package:
	python -m build

api:
	sentinel api

review-ui:
	python -m http.server 8080 --bind 127.0.0.1 --directory website

review-ui-check:
	node --test tests/review_ui/core.test.mjs
	node tests/review_ui/check.mjs

self-scan:
	sentinel scan . --through module1 --output artifacts/self-scan.json

kb-bootstrap:
	python scripts/build_vulnerability_graph.py

