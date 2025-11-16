# System Call Tracing Example

This example demonstrates how to use the eBPF observability framework to trace system calls.

## Basic System Call Tracing

Trace common file operations:

```bash
sudo ./bin/ebpf-obs syscall --trace open,read,write
```

## Trace Specific System Calls

Monitor only file open operations:

```bash
sudo ./bin/ebpf-obs syscall --trace open
```

Monitor file I/O operations:

```bash
sudo ./bin/ebpf-obs syscall --trace read,write
```

## Monitor Network System Calls

Trace network-related system calls:

```bash
sudo ./bin/ebpf-obs syscall --network --trace connect,accept,bind
```

## Filter by Process ID

Monitor system calls from a specific process:

```bash
sudo ./bin/ebpf-obs syscall --pid 1234
```

## Filter by Filename Pattern

Monitor operations on files matching a pattern:

```bash
sudo ./bin/ebpf-obs syscall --filter "/var/log/*"
```

## Export to JSON

Export system call events to a JSON file:

```bash
sudo ./bin/ebpf-obs syscall --export json --output syscall_events.json
```

## Using Configuration File

Create a configuration file `syscall_config.yaml`:

```yaml
syscalls:
  trace: ["open", "read", "write", "close"]
  files: true
  network: false
  filter: "/etc/*"
  buffer_size: 1000

output:
  format: "terminal"
  verbose: true
```

Run with configuration:

```bash
sudo ./bin/ebpf-obs syscall --config syscall_config.yaml
```

## Real-world Examples

### Monitor Web Server File Access

Monitor file operations by a web server:

```bash
# Find nginx process ID
NGINX_PID=$(pgrep nginx | head -1)

# Monitor its file operations
sudo ./bin/ebpf-obs syscall --pid $NGINX_PID --trace open,read,write
```

### Monitor Database Operations

Monitor database file operations:

```bash
# Find database process
DB_PID=$(pgrep mysqld || pgrep postgres)

# Monitor file operations
sudo ./bin/ebpf-obs syscall --pid $DB_PID --trace open,read,write,fsync
```

### Monitor Configuration Changes

Monitor access to configuration files:

```bash
sudo ./bin/ebpf-obs syscall --filter "/etc/*" --trace open,write
```

## Example Output

Terminal output format:

```
SYSCALL  14:30:25.123  1234  nginx    open    3       /var/www/html/index.html    0
SYSCALL  14:30:25.124  1234  nginx    read    1024    /var/www/html/index.html    1024
SYSCALL  14:30:25.125  1234  nginx    write   512     /var/log/nginx/access.log   512
```

JSON output format:

```json
{
  "type": 3,
  "timestamp": "2024-01-15T14:30:25.123456789Z",
  "pid": 1234,
  "tid": 1234,
  "comm": "nginx",
  "data": {
    "syscall_nr": 2,
    "ret": 3,
    "filename": "/var/www/html/index.html",
    "size": 0
  }
}
```

## Advanced Usage

### Combine Multiple System Calls

Monitor multiple types of operations:

```bash
sudo ./bin/ebpf-obs syscall --trace open,read,write,close,stat,access
```

### Monitor Specific Directory

Monitor all operations in a directory:

```bash
sudo ./bin/ebpf-obs syscall --filter "/home/user/documents/*"
```

### Generate Report

Create a detailed report of system call activity:

```bash
sudo ./bin/ebpf-obs syscall --export json --output syscall_report.json
```

## Troubleshooting

### No Events Shown
- Ensure there's actual system call activity
- Try filtering by a specific process ID
- Check if the process is actually making the syscalls you're tracing

### Permission Denied
Make sure you're running with sudo privileges:
```bash
sudo ./bin/ebpf-obs syscall ...
```

### High Event Rate
If you're getting too many events, try:
- Filtering by specific process ID (`--pid`)
- Filtering by specific system calls (`--trace`)
- Using filename filters (`--filter`)

## Performance Considerations

- System call tracing can generate high event rates
- Use filters to reduce noise
- Consider using larger buffer sizes for high-throughput systems
- Monitor CPU usage when running long-term traces