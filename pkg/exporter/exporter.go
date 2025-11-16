package exporter

import (
    "encoding/json"
    "fmt"
    "net/http"
    "os"
    "text/tabwriter"

    "github.com/ebpf-observability/framework/pkg/events"
)

// Exporter interface for different output formats
type Exporter interface {
    ExportNetworkEvent(data []byte) error
    ExportSyscallEvent(data []byte) error
    ExportPerformanceReport(report interface{}) error
    Close() error
}

// TerminalExporter outputs events to terminal
type TerminalExporter struct {
    writer *tabwriter.Writer
}

// JSONExporter outputs events in JSON format
type JSONExporter struct {
    file     *os.File
    encoder  *json.Encoder
}

// PrometheusExporter outputs metrics in Prometheus format
type PrometheusExporter struct {
    server *http.Server
    events chan []byte
}

// NewExporter creates a new exporter based on the format
func NewExporter(format string) (Exporter, error) {
    switch format {
    case "terminal":
        return NewTerminalExporter()
    case "json":
        return NewJSONExporter("")
    case "prometheus":
        return NewPrometheusExporter(":9090")
    default:
        return nil, fmt.Errorf("unsupported export format: %s", format)
    }
}

// NewTerminalExporter creates a new terminal exporter
func NewTerminalExporter() (*TerminalExporter, error) {
    writer := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
    return &TerminalExporter{writer: writer}, nil
}

func (te *TerminalExporter) ExportNetworkEvent(data []byte) error {
    event, err := events.ParseEvent(data)
    if err != nil {
        return err
    }

    switch netEvent := event.Data.(type) {
    case *events.NetworkConnEvent:
        fmt.Fprintf(te.writer, "NETWORK_CONN\t%s\t%d\t%s\t%s:%d->%s:%d\t%s\t%d\n",
            event.Timestamp.Format("15:04:05.000"),
            event.PID,
            event.Comm,
            netEvent.SAddr, netEvent.SPort, netEvent.DAddr, netEvent.DPort,
            getProtocolName(netEvent.Protocol),
            netEvent.State)
    case *events.NetworkPacketEvent:
        fmt.Fprintf(te.writer, "NETWORK_PKT\t%s\t%d\t%s\t%s:%d->%s:%d\t%s\t%d\t%d\n",
            event.Timestamp.Format("15:04:05.000"),
            event.PID,
            event.Comm,
            netEvent.SAddr, netEvent.SPort, netEvent.DAddr, netEvent.DPort,
            getProtocolName(netEvent.Protocol),
            netEvent.Len,
            netEvent.Flags)
    }

    return te.writer.Flush()
}

func (te *TerminalExporter) ExportSyscallEvent(data []byte) error {
    event, err := events.ParseEvent(data)
    if err != nil {
        return err
    }

    syscallEvent, ok := event.Data.(*events.SyscallEvent)
    if !ok {
        return fmt.Errorf("invalid syscall event data")
    }

    fmt.Fprintf(te.writer, "SYSCALL\t%s\t%d\t%s\t%s\t%d\t%s\t%d\n",
        event.Timestamp.Format("15:04:05.000"),
        event.PID,
        event.Comm,
        getSyscallName(syscallEvent.SyscallNr),
        syscallEvent.Ret,
        syscallEvent.Filename,
        syscallEvent.Size)

    return te.writer.Flush()
}

func (te *TerminalExporter) ExportPerformanceReport(report interface{}) error {
    fmt.Fprintf(te.writer, "\n=== PERFORMANCE REPORT ===\n")
    
    // This is a simplified version - in production you'd format the report properly
    fmt.Fprintf(te.writer, "Report generated at: %s\n", 
        fmt.Sprintf("%v", report))
    
    return te.writer.Flush()
}

func (te *TerminalExporter) Close() error {
    return te.writer.Flush()
}

// NewJSONExporter creates a new JSON exporter
func NewJSONExporter(filename string) (*JSONExporter, error) {
    var file *os.File
    var err error

    if filename == "" {
        file = os.Stdout
    } else {
        file, err = os.Create(filename)
        if err != nil {
            return nil, err
        }
    }

    encoder := json.NewEncoder(file)
    encoder.SetIndent("", "  ")

    return &JSONExporter{
        file:    file,
        encoder: encoder,
    }, nil
}

func (je *JSONExporter) ExportNetworkEvent(data []byte) error {
    event, err := events.ParseEvent(data)
    if err != nil {
        return err
    }

    return je.encoder.Encode(event)
}

func (je *JSONExporter) ExportSyscallEvent(data []byte) error {
    event, err := events.ParseEvent(data)
    if err != nil {
        return err
    }

    return je.encoder.Encode(event)
}

func (je *JSONExporter) ExportPerformanceReport(report interface{}) error {
    return je.encoder.Encode(report)
}

func (je *JSONExporter) Close() error {
    if je.file != os.Stdout {
        return je.file.Close()
    }
    return nil
}

// NewPrometheusExporter creates a new Prometheus exporter
func NewPrometheusExporter(addr string) (*PrometheusExporter, error) {
    exporter := &PrometheusExporter{
        events: make(chan []byte, 1000),
    }

    mux := http.NewServeMux()
    mux.HandleFunc("/metrics", exporter.handleMetrics)
    mux.HandleFunc("/health", exporter.handleHealth)

    exporter.server = &http.Server{
        Addr:    addr,
        Handler: mux,
    }

    go func() {
        if err := exporter.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
            fmt.Fprintf(os.Stderr, "Prometheus server error: %v\n", err)
        }
    }()

    return exporter, nil
}

func (pe *PrometheusExporter) ExportNetworkEvent(data []byte) error {
    select {
    case pe.events <- data:
    default:
        // Channel full, drop event
    }
    return nil
}

func (pe *PrometheusExporter) ExportSyscallEvent(data []byte) error {
    select {
    case pe.events <- data:
    default:
        // Channel full, drop event
    }
    return nil
}

func (pe *PrometheusExporter) ExportPerformanceReport(report interface{}) error {
    // For Prometheus, reports are handled through the metrics endpoint
    return nil
}

func (pe *PrometheusExporter) Close() error {
    if pe.server != nil {
        return pe.server.Close()
    }
    return nil
}

func (pe *PrometheusExporter) handleMetrics(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/plain")
    
    // This is a simplified metrics endpoint
    // In production, you'd maintain proper counters and gauges
    fmt.Fprintf(w, "# HELP ebpf_events_total Total number of eBPF events\n")
    fmt.Fprintf(w, "# TYPE ebpf_events_total counter\n")
    fmt.Fprintf(w, "ebpf_events_total %d\n", len(pe.events))
    
    fmt.Fprintf(w, "# HELP ebpf_exporter_up Exporter status\n")
    fmt.Fprintf(w, "# TYPE ebpf_exporter_up gauge\n")
    fmt.Fprintf(w, "ebpf_exporter_up 1\n")
}

func (pe *PrometheusExporter) handleHealth(w http.ResponseWriter, r *http.Request) {
    w.WriteHeader(http.StatusOK)
    w.Write([]byte("OK"))
}

// Helper functions
func getProtocolName(protocol uint8) string {
    switch protocol {
    case 1:
        return "ICMP"
    case 6:
        return "TCP"
    case 17:
        return "UDP"
    default:
        return fmt.Sprintf("PROTO_%d", protocol)
    }
}

func getSyscallName(syscallNr uint32) string {
    // This is a simplified mapping
    switch syscallNr {
    case 0:
        return "read"
    case 1:
        return "write"
    case 2:
        return "open"
    case 3:
        return "close"
    case 4:
        return "stat"
    case 5:
        return "fstat"
    case 6:
        return "lstat"
    case 7:
        return "poll"
    case 8:
        return "lseek"
    case 9:
        return "mmap"
    case 10:
        return "mprotect"
    case 11:
        return "munmap"
    case 12:
        return "brk"
    case 13:
        return "rt_sigaction"
    case 14:
        return "rt_sigprocmask"
    case 15:
        return "rt_sigreturn"
    case 16:
        return "ioctl"
    case 17:
        return "pread64"
    case 18:
        return "pwrite64"
    case 19:
        return "readv"
    case 20:
        return "writev"
    case 21:
        return "access"
    case 22:
        return "pipe"
    case 23:
        return "select"
    case 24:
        return "sched_yield"
    case 25:
        return "mremap"
    case 26:
        return "msync"
    case 27:
        return "mincore"
    case 28:
        return "madvise"
    case 29:
        return "shmget"
    case 30:
        return "shmat"
    case 31:
        return "shmctl"
    case 32:
        return "dup"
    case 33:
        return "dup2"
    case 34:
        return "pause"
    case 35:
        return "nanosleep"
    case 36:
        return "getitimer"
    case 37:
        return "alarm"
    case 38:
        return "setitimer"
    case 39:
        return "getpid"
    case 40:
        return "sendfile"
    case 41:
        return "socket"
    case 42:
        return "connect"
    default:
        return fmt.Sprintf("syscall_%d", syscallNr)
    }
}