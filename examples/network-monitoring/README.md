# Network Monitoring Example

This example demonstrates how to use the eBPF observability framework to monitor network connections and packets.

## Basic Network Monitoring

Monitor all network connections on the loopback interface:

```bash
sudo ./bin/ebpf-obs network --interface lo
```

## Monitor Specific Ports

Monitor connections to specific ports (HTTP, HTTPS, SSH):

```bash
sudo ./bin/ebpf-obs network --ports 80,443,22
```

## Monitor Specific Protocol

Monitor only TCP connections:

```bash
sudo ./bin/ebpf-obs network --protocol tcp
```

Monitor only UDP packets:

```bash
sudo ./bin/ebpf-obs network --protocol udp --packets
```

## Export to JSON

Export network events to a JSON file:

```bash
sudo ./bin/ebpf-obs network --export json --output network_events.json
```

## Export to Prometheus

Start a Prometheus exporter on port 9090:

```bash
sudo ./bin/ebpf-obs network --export prometheus --port 9090
```

Then access metrics at http://localhost:9090/metrics

## Using Configuration File

Create a configuration file `network_config.yaml`:

```yaml
network:
  interface: "eth0"
  ports: [80, 443, 8080]
  protocol: "tcp"
  packets: true
  connections: true
  buffer_size: 1000

output:
  format: "json"
  verbose: true
```

Run with configuration:

```bash
sudo ./bin/ebpf-obs network --config network_config.yaml
```

## Filter by Process ID

Monitor network activity from a specific process:

```bash
sudo ./bin/ebpf-obs network --pid 1234
```

## Example Output

Terminal output format:

```
NETWORK_CONN  14:30:25.123  1234  nginx    192.168.1.100:80->10.0.0.1:54321  TCP  1
NETWORK_PKT   14:30:25.124  1234  nginx    192.168.1.100:80->10.0.0.1:54321  TCP  1024  0
NETWORK_CONN  14:30:25.125  5678  curl     10.0.0.1:54321->192.168.1.100:80  TCP  1
```

JSON output format:

```json
{
  "type": 1,
  "timestamp": "2024-01-15T14:30:25.123456789Z",
  "pid": 1234,
  "tid": 1234,
  "comm": "nginx",
  "data": {
    "protocol": 6,
    "saddr": "192.168.1.100",
    "daddr": "10.0.0.1",
    "sport": 80,
    "dport": 54321,
    "state": 1
  }
}
```

## Troubleshooting

### Permission Denied
Make sure you're running with sudo privileges:
```bash
sudo ./bin/ebpf-obs network ...
```

### Interface Not Found
Check available interfaces:
```bash
ip link show
```

### No Events
- Check if there's actual network traffic
- Try monitoring the loopback interface (`--interface lo`) for testing
- Verify the eBPF programs loaded correctly with verbose output (`--verbose`)