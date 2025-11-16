# Makefile for eBPF Observability Framework

.PHONY: all build build-ebpf clean test test-integration install deps

# Variables
BPF_CLANG ?= clang
BPF_CLANG_FLAGS ?= -O2 -target bpf -c -g
BPF_INCLUDES ?= -I/usr/include/$(shell uname -m)-linux-gnu
GO_BUILD_FLAGS ?= -ldflags="-s -w"
BUILD_DIR ?= bin
EBPF_DIR ?= ebpf
PKG_DIR ?= pkg

# Default target
all: deps build-ebpf build

# Install dependencies
deps:
	@echo "Installing Go dependencies..."
	go mod tidy
	go mod download

# Build eBPF programs
build-ebpf:
	@echo "Building eBPF programs..."
	@mkdir -p $(BUILD_DIR)
	$(BPF_CLANG) $(BPF_CLANG_FLAGS) $(BPF_INCLUDES) -o $(BUILD_DIR)/network.o $(EBPF_DIR)/network.c
	$(BPF_CLANG) $(BPF_CLANG_FLAGS) $(BPF_INCLUDES) -o $(BUILD_DIR)/syscalls.o $(EBPF_DIR)/syscalls.c
	$(BPF_CLANG) $(BPF_CLANG_FLAGS) $(BPF_INCLUDES) -o $(BUILD_DIR)/performance.o $(EBPF_DIR)/performance.c

# Build Go application
build:
	@echo "Building Go application..."
	@mkdir -p $(BUILD_DIR)
	go build $(GO_BUILD_FLAGS) -o $(BUILD_DIR)/ebpf-obs ./cmd/ebpf-obs

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -rf $(BUILD_DIR)
	go clean

# Run tests
test:
	@echo "Running unit tests..."
	go test -v ./...

# Run integration tests (requires root)
test-integration:
	@echo "Running integration tests..."
	sudo go test -v -tags=integration ./...

# Install to system
install: all
	@echo "Installing to /usr/local/bin..."
	sudo cp $(BUILD_DIR)/ebpf-obs /usr/local/bin/

# Development targets
dev-ebpf: build-ebpf
	@echo "eBPF programs built for development"

dev-go: build
	@echo "Go application built for development"

# Format code
fmt:
	@echo "Formatting Go code..."
	go fmt ./...

# Lint code
lint:
	@echo "Linting Go code..."
	golangci-lint run

# Generate documentation
docs:
	@echo "Generating documentation..."
	godoc -http=:6060

# Help target
help:
	@echo "Available targets:"
	@echo "  all           - Build everything"
	@echo "  build         - Build Go application"
	@echo "  build-ebpf    - Build eBPF programs"
	@echo "  clean         - Clean build artifacts"
	@echo "  test          - Run unit tests"
	@echo "  test-integration - Run integration tests"
	@echo "  install       - Install to system"
	@echo "  deps          - Install dependencies"
	@echo "  fmt           - Format Go code"
	@echo "  lint          - Lint Go code"
	@echo "  docs          - Generate documentation"
	@echo "  help          - Show this help"