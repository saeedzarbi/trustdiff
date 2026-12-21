.PHONY: help build-go test-go test-py test demo lint-go clean

help: ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-10s %s\n", $$1, $$2}'

build-go: ## Build the trustdiff CLI
	cd engine-go && go build -o ../bin/trustdiff ./cmd/trustdiff

lint-go: ## Format Go sources
	cd engine-go && gofmt -w .

test-go: build-go ## Run Go tests
	cd engine-go && go test ./...

test-py: ## Run Python tests
	cd agent-py && pip install -e ".[dev]" -q && python -m pytest -q

test: test-go test-py ## Run all tests

demo: build-go ## Offline scan of example diffs
	./bin/trustdiff scan --diff examples/classifieds-service/diffs/01_idor_missing_authz.diff --format md --offline || true
	./bin/trustdiff scan --diff examples/classifieds-service/diffs/02_k8s_privileged_rbac.diff --format md --offline || true
	./bin/trustdiff scan --diff examples/classifieds-service/diffs/03_benign_refactor.diff --format md --offline

clean: ## Remove build artifacts
	rm -rf bin agent-py/.pytest_cache agent-py/src/trustdiff_agent.egg-info
