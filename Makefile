BINARY := resolver
PKG     := ./...
# Host 5353 is taken by macOS mDNSResponder/Bonjour, so default to 15353.
DNS_ADDR     ?= 127.0.0.1:15353
METRICS_ADDR ?= 127.0.0.1:9153

.PHONY: help build run run-recursive test test-race cover vet lint tidy bench \
        docker compose-up compose-down clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: ## Compile the resolver binary into ./bin
	@mkdir -p bin
	go build -trimpath -ldflags="-s -w" -o bin/$(BINARY) ./cmd/resolver

run: ## Run in forward mode (works behind restrictive networks)
	go run ./cmd/resolver -dns $(DNS_ADDR) -metrics $(METRICS_ADDR) \
		-mode forward -log-format text -log-level debug

run-recursive: ## Run as a from-scratch recursive resolver (walks the roots)
	go run ./cmd/resolver -dns $(DNS_ADDR) -metrics $(METRICS_ADDR) \
		-mode recursive -log-format text -log-level info

test: ## Run unit and integration tests
	go test $(PKG)

test-race: ## Run tests with the race detector
	go test -race $(PKG)

cover: ## Run tests and open an HTML coverage report
	go test -coverprofile=coverage.out $(PKG)
	go tool cover -html=coverage.out

bench: ## Run benchmarks
	go test -run='^$$' -bench=. -benchmem $(PKG)

vet: ## Run go vet
	go vet $(PKG)

lint: ## Run golangci-lint if installed
	@command -v golangci-lint >/dev/null 2>&1 && golangci-lint run || \
		echo "golangci-lint not installed; skipping (see https://golangci-lint.run)"

tidy: ## Tidy go.mod/go.sum
	go mod tidy

docker: ## Build the container image
	docker build -t dns-resolver:latest .

compose-up: ## Start resolver + Prometheus + Grafana + OTel collector
	docker compose -f deploy/docker-compose.yml up --build

compose-down: ## Tear the stack down
	docker compose -f deploy/docker-compose.yml down -v

clean: ## Remove build artifacts
	rm -rf bin coverage.out
