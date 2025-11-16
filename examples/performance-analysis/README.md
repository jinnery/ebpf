# Performance Analysis Example

This example demonstrates how to use the eBPF observability framework to monitor performance metrics.

## Basic Performance Monitoring

Monitor function execution times and memory allocation:

```bash
sudo ./bin/ebpf-obs perf
```

## Monitor Specific Functions

Monitor specific kernel functions:

```bash
sudo ./bin/ebpf-obs perf --functions "do_fork,schedule,do_sys_open"
```

## Monitor Memory Allocation Only

Monitor memory allocation and deallocation:

```bash
sudo ./bin/ebpf-obs perf --memory --functions ""
```

## Generate Performance Report

Generate a detailed performance report every 5 seconds:

```bash
sudo ./bin/ebpf-obs perf --report --interval 5
```

## Export Report to File

Save performance report to a JSON file:

```bash
sudo ./bin/ebpf-obs perf --report --output-file performance_report.json
```

## Using Configuration File

Create a configuration file `perf_config.yaml`:

```yaml
performance:
  functions: ["do_fork", "schedule", "__kmalloc", "kfree"]
  memory: true
  report: true
  output_file: "perf_report.json"
  interval: 10
  buffer_size: 1000

output:
  format: "json"
  verbose: true
```

Run with configuration:

```bash
sudo ./bin/ebpf-obs perf --config perf_config.yaml
```

## Real-world Examples

### Monitor System Performance

Monitor overall system performance:

```bash
sudo ./bin/ebpf-obs perf --functions "do_fork,schedule" --memory --report --interval 10
```

### Monitor Application Performance

Monitor performance of a specific application:

```bash
# Find application PID
APP_PID=$(pgrep myapp)

# Monitor its performance
sudo ./bin/ebpf-obs perf --pid $APP_PID --report --interval 5
```

### Stress Test Monitoring

Monitor performance during stress testing:

```bash
# Start performance monitoring in background
sudo ./bin/ebpf-obs perf --report --interval 2 --output-file stress_test.json &

# Run stress test
stress --cpu 4 --timeout 30s

# Stop monitoring
kill %1
```

## Example Output

Terminal output format:

```
=== PERFORMANCE REPORT ===
Report generated at: 2024-01-15 14:30:25.123456789 +0000 UTC

Function Metrics:
  do_fork: 15 calls, avg 2.5ms, min 1.2ms, max 5.8ms
  schedule: 1250 calls, avg 0.1ms, min 0.01ms, max 2.3ms

Memory Metrics:
  PID 1234: allocated 2.5MB, freed 1.8MB, current 0.7MB
  PID 5678: allocated 1.2MB, freed 0.9MB, current 0.3MB

Summary:
  Total events: 1500
  Total function calls: 1265
  Total memory allocated: 3.7MB
  Average function time: 0.15ms
  Top functions: [schedule, do_fork]
```

JSON output format:

```json
{
  "timestamp": "2024-01-15T14:30:25.123456789Z",
  "duration": 5000000000,
  "function_metrics": {
    "do_fork": {
      "name": "do_fork",
      "call_count": 15,
      "total_time": 37500000,
      "min_time": 1200000,
      "max_time": 5800000,
      "avg_time": 2500000,
      "last_called": "2024-01-15T14:30:25.120Z"
    }
  },
  "memory_metrics": {
    "1234": {
      "pid": 1234,
      "allocated_total": 2621440,
      "freed_total": 1887436,
      "current_usage": 734004,
      "last_update": "2024-01-15T14:30:25.120Z"
    }
  },
  "summary": {
    "total_events": 1500,
    "total_function_calls": 1265,
    "total_memory_alloc": 3879732,
    "avg_function_time": 150000,
    "top_functions": ["schedule", "do_fork"]
  }
}
```

## Advanced Analysis

### Compare Performance Before/After Changes

1. Generate baseline report:
```bash
sudo ./bin/ebpf-obs perf --report --output-file baseline.json --interval 10 &
BASELINE_PID=$!
# Run test scenario
sleep 30
kill $BASELINE_PID
```

2. Generate report after changes:
```bash
sudo ./bin/ebpf-obs perf --report --output-file after_changes.json --interval 10 &
AFTER_PID=$!
# Run same test scenario
sleep 30
kill $AFTER_PID
```

3. Compare the reports manually or with a script

### Identify Performance Bottlenecks

Monitor functions with pattern matching to find bottlenecks:

```bash
# Monitor all functions starting with "do_"
sudo ./bin/ebpf-obs perf --functions "do_*" --report --interval 5

# Monitor memory-related functions
sudo ./bin/ebpf-obs perf --functions "*alloc*,*free*" --memory --report --interval 5
```

## Performance Optimization Tips

### Reduce Overhead
- Monitor only specific functions you're interested in
- Increase reporting interval for long-term monitoring
- Use appropriate buffer sizes

### Improve Accuracy
- Run monitoring for sufficient duration to get meaningful samples
- Filter by specific processes when possible
- Consider system load when interpreting results

### Data Analysis
- Export to JSON for further analysis
- Use the report data to create graphs and charts
- Compare performance under different conditions

## Troubleshooting

### No Performance Data
- Ensure the system is active (try generating some load)
- Check if you're monitoring the right functions
- Verify eBPF programs loaded correctly with verbose output

### High CPU Usage
- Reduce the number of monitored functions
- Increase the reporting interval
- Use larger buffer sizes to reduce context switches

### Missing Memory Data
- Memory tracking has limitations in eBPF
- Some memory allocations may not be captured
- Consider using additional tools for comprehensive memory analysis

## Integration with Other Tools

### Combine with System Call Tracing

Get both performance and system call data:

```bash
# Terminal 1: Performance monitoring
sudo ./bin/ebpf-obs perf --report --interval 5 &

# Terminal 2: System call tracing
sudo ./bin/ebpf-obs syscall --trace open,read,write &
```

### Export to Monitoring Systems

Use JSON output to feed data into monitoring systems:

```bash
sudo ./bin/ebpf-obs perf --export json --output - | jq '.summary' | \
  curl -X POST -H 'Content-Type: application/json' \
  -d @- http://monitoring-system/api/metrics
```