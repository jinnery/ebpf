#!/bin/bash

# Demo script for eBPF Observability Framework

set -e

echo "=== eBPF Observability Framework Demo ==="
echo

# Check if binary exists
if [ ! -f "./bin/ebpf-obs" ]; then
    echo "Binary not found. Building first..."
    ./scripts/build.sh
fi

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "Warning: This script requires root privileges for eBPF operations."
    echo "Please run with sudo: sudo $0"
    exit 1
fi

echo "1. Network Monitoring Demo"
echo "=========================="
echo "Monitoring network connections for 10 seconds..."
timeout 10s ./bin/ebpf-obs network --interface lo --ports 22,80,443 || true
echo

echo "2. System Call Tracing Demo"
echo "============================"
echo "Tracing file operations for 5 seconds..."
timeout 5s ./bin/ebpf-obs syscall --trace open,read,write || true
echo

echo "3. Performance Monitoring Demo"
echo "==============================="
echo "Monitoring performance metrics for 5 seconds..."
timeout 5s ./bin/ebpf-obs perf --report || true
echo

echo "4. JSON Export Demo"
echo "==================="
echo "Exporting network events to JSON..."
timeout 3s ./bin/ebpf-obs network --export json --output demo_network.json || true
if [ -f "demo_network.json" ]; then
    echo "JSON output saved to demo_network.json"
    echo "First few lines:"
    head -10 demo_network.json
fi
echo

echo "Demo completed!"
echo
echo "To run individual commands:"
echo "  sudo ./bin/ebpf-obs network --help"
echo "  sudo ./bin/ebpf-obs syscall --help"
echo "  sudo ./bin/ebpf-obs perf --help"