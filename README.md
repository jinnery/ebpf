# eBPF Observability Framework

A comprehensive eBPF-based observability framework written in Go for monitoring system calls, network traffic, and performance metrics.

## Features

- **Network Monitoring**: TCP/UDP connection tracking and packet inspection
- **System Call Tracing**: Monitor open, read, write, connect, and other system calls
- **Performance Metrics**: Function execution time and memory allocation tracking
- **Real-time Events**: Live event streaming to terminal
- **Data Export**: Support for terminal output, JSON, and Prometheus formats
- **CLI Tools**: Command-line interface for configuration and querying

## Project Structure

```
.
├── ebpf/                 # eBPF kernel space code (C)
│   ├── common.h          # Common definitions
│   ├── network.c         # Network monitoring eBPF program
│   ├── syscalls.c        # System call tracing eBPF program
│   └── performance.c     # Performance monitoring eBPF program
├── cmd/                  # CLI tools
│   └── ebpf-obs/         # Main CLI application
├── pkg/                  # Go library code
│   ├── events/           # Event handling
│   ├── aggregator/       # Data aggregation
│   ├── exporter/         # Data export formats
│   └── loader/           # eBPF program loading
├── examples/             # Usage examples
├── configs/              # Configuration files
└── scripts/              # Build and utility scripts
```

## Prerequisites

- Linux kernel version >= 4.18 (for eBPF support)
- Go 1.21 or later
- clang/llvm for eBPF compilation
- libbpf development headers

### Install Dependencies

```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y clang llvm libelf-dev libbpf-dev linux-headers-$(uname -r)

# CentOS/RHEL
sudo yum install -y clang llvm elfutils-libelf-devel libbpf-devel kernel-devel
```

## Building

```bash
# Build eBPF programs
make build-ebpf

# Build Go application
make build

# Build everything
make all
```

## Usage

### Basic Network Monitoring

```bash
# Monitor network connections
sudo ./bin/ebpf-obs network --interface eth0

# Monitor specific ports
sudo ./bin/ebpf-obs network --ports 80,443,8080
```

### System Call Tracing

```bash
# Trace file operations
sudo ./bin/ebpf-obs syscall --trace open,read,write

# Trace specific process
sudo ./bin/ebpf-obs syscall --pid 1234
```

### Performance Monitoring

```bash
# Monitor function execution times
sudo ./bin/ebpf-obs perf --functions "do_*"

# Generate performance report
sudo ./bin/ebpf-obs perf --report --output report.json
```

### Data Export

```bash
# Export to JSON format
sudo ./bin/ebpf-obs network --export json --output network.json

# Export to Prometheus format
sudo ./bin/ebpf-obs network --export prometheus --port 9090
```

## Examples

See the `examples/` directory for detailed usage examples:

- `network-monitoring/`: Complete network monitoring setup
- `syscall-tracing/`: System call tracing examples
- `performance-analysis/`: Performance monitoring examples

## Configuration

Configuration files can be placed in `configs/` or specified via command line:

```yaml
# configs/default.yaml
network:
  interface: "eth0"
  ports: [80, 443, 8080]
  
syscalls:
  trace: ["open", "read", "write", "connect"]
  
output:
  format: "terminal"
  buffer_size: 1000
```

## Development

### Adding New eBPF Programs

1. Create new `.c` file in `ebpf/` directory
2. Define event structures in `ebpf/common.h`
3. Implement corresponding Go loader in `pkg/loader/`
4. Add CLI commands in `cmd/ebpf-obs/`

### Testing

```bash
# Run unit tests
make test

# Run integration tests (requires root)
sudo make test-integration
```

## Security Considerations

- This tool requires root privileges to load eBPF programs
- eBPF programs run in kernel space and should be carefully audited
- Monitor system resources when running long-term observations

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## Support

For issues and questions:
- Create an issue on GitHub
- Check the examples directory
- Review the documentation