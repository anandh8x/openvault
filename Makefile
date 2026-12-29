PYTHON ?= python3.12
VENV ?= .venv

.PHONY: build test lint proto clean

build:
	mkdir -p build
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o build/vbackup-mover ./cmd/vbackup-mover

test: build
	$(VENV)/bin/python -m pytest -q
	go test ./...

lint:
	$(VENV)/bin/pyflakes src scripts tests

proto:
	$(VENV)/bin/python scripts/gen_proto.py

clean:
	rm -rf build .pytest_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
