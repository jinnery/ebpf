#!/bin/bash

# Build script for eBPF Observability Framework

set -e

echo "Building eBPF Observability Framework..."

# Check if we're in the right directory
if [ ! -f "go.mod" ]; then
    echo "Error: go.mod not found. Please run this script from the project root."
    exit 1
fi

# Check dependencies
echo "Checking dependencies..."
if ! command -v clang &> /dev/null; then
    echo "Error: clang is required but not installed."
    echo "Please install clang: sudo apt-get install clang"
    exit 1
fi

if ! command -v go &> /dev/null; then
    echo "Error: Go is required but not installed."
    echo "Please install Go: https://golang.org/dl/"
    exit 1
fi

# Create build directory
mkdir -p bin

# Build eBPF programs
echo "Building eBPF programs..."
clang -O2 -target bpf -c -g -I/usr/include/$(uname -m)-linux-gnu \
    -o bin/network.o ebpf/network.c
clang -O2 -target bpf -c -g -I/usr/include/$(uname -m)-linux-gnu \
    -o bin/syscalls.o ebpf/syscalls.c
clang -O2 -target bpf -c -g -I/usr/include/$(uname -m)-linux-gnu \
    -o bin/performance.o ebpf/performance.c

echo "eBPF programs built successfully."

# Build Go application
echo "Building Go application..."
go build -ldflags="-s -w" -o bin/ebpf-obs ./cmd/ebpf-obs

echo "Go application built successfully."

# Set permissions
chmod +x bin/ebpf-obs

echo "Build completed successfully!"
echo "Binary available at: ./bin/ebpf-obs"
echo ""
echo "Usage examples:"
echo "  sudo ./bin/ebpf-obs network --interface eth0"
echo "  sudo ./bin/ebpf-obs syscall --trace open,read,write"
echo "  sudo ./bin/ebpf-obs perf --report"