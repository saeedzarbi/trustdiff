.PHONY: help build-go test-go test-py test clean

help: ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-10s %s\n", $$1, $$2}'

build-go: ## Build the trustdiff CLI
	cd engine-go && go build -o ../bin/trustdiff ./cmd/trustdiff

test-go: ## Run Go tests
	cd engine-go && go test ./...

test-py: ## Run Python tests
	cd agent-py && python -m pytest -q

test: test-go test-py ## Run all tests

clean: ## Remove build artifacts
	rm -rf bin agent-py/.pytest_cache
