package loader

import (
    "fmt"
    "os"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
    "github.com/cilium/ebpf/perf"
    "github.com/cilium/ebpf/rlimit"
)

// EBPFLoader handles loading and managing eBPF programs
type EBPFLoader struct {
    collection *ebpf.Collection
    links      []link.Link
    reader     *perf.Reader
}

// NewEBPFLoader creates a new eBPF loader
func NewEBPFLoader() (*EBPFLoader, error) {
    // Remove memory lock limit
    if err := rlimit.RemoveMemlock(); err != nil {
        return nil, fmt.Errorf("failed to remove memory lock limit: %v", err)
    }

    return &EBPFLoader{
        links: make([]link.Link, 0),
    }, nil
}

// LoadNetworkPrograms loads network monitoring eBPF programs
func (l *EBPFLoader) LoadNetworkPrograms() error {
    // Load compiled eBPF program
    spec, err := ebpf.LoadCollectionSpec("bin/network.o")
    if err != nil {
        return fmt.Errorf("failed to load network collection spec: %v", err)
    }

    collection, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("failed to create network collection: %v", err)
    }

    l.collection = collection

    // Attach kprobes
    programs := map[string]string{
        "kprobe_tcp_v4_connect":    "tcp_v4_connect",
        "kretprobe_tcp_v4_connect": "tcp_v4_connect",
        "kprobe_udp_sendmsg":       "udp_sendmsg",
        "kprobe_udp_recvmsg":       "udp_recvmsg",
    }

    for progName, symbol := range programs {
        prog := collection.Programs[progName]
        if prog == nil {
            return fmt.Errorf("program %s not found", progName)
        }

        var kp link.Link
        var err error

        if progName[:7] == "kprobe_" {
            kp, err = link.Kprobe(symbol, prog, nil)
        } else if progName[:9] == "kretprobe_" {
            kp, err = link.Kretprobe(symbol, prog, nil)
        }

        if err != nil {
            return fmt.Errorf("failed to attach %s: %v", progName, err)
        }

        l.links = append(l.links, kp)
    }

    // Initialize perf reader
    eventsMap := collection.Maps["events"]
    if eventsMap == nil {
        return fmt.Errorf("events map not found")
    }

    reader, err := perf.NewReader(eventsMap, os.Getpagesize()*64)
    if err != nil {
        return fmt.Errorf("failed to create perf reader: %v", err)
    }

    l.reader = reader

    return nil
}

// LoadPacketPrograms loads packet monitoring eBPF programs
func (l *EBPFLoader) LoadPacketPrograms() error {
    // For now, packet programs are included in network programs
    // This can be extended to use XDP for high-performance packet processing
    return nil
}

// LoadFileSyscallPrograms loads file system call monitoring eBPF programs
func (l *EBPFLoader) LoadFileSyscallPrograms() error {
    // Load compiled eBPF program
    spec, err := ebpf.LoadCollectionSpec("bin/syscalls.o")
    if err != nil {
        return fmt.Errorf("failed to load syscalls collection spec: %v", err)
    }

    collection, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("failed to create syscalls collection: %v", err)
    }

    if l.collection == nil {
        l.collection = collection
    }

    // Attach kprobes for file operations
    programs := map[string]string{
        "kprobe_do_sys_open":   "do_sys_open",
        "kretprobe_do_sys_open": "do_sys_open",
        "kprobe_vfs_read":      "vfs_read",
        "kretprobe_vfs_read":   "vfs_read",
        "kprobe_vfs_write":     "vfs_write",
        "kretprobe_vfs_write":  "vfs_write",
    }

    for progName, symbol := range programs {
        prog := collection.Programs[progName]
        if prog == nil {
            return fmt.Errorf("program %s not found", progName)
        }

        var kp link.Link
        var err error

        if progName[:7] == "kprobe_" {
            kp, err = link.Kprobe(symbol, prog, nil)
        } else if progName[:9] == "kretprobe_" {
            kp, err = link.Kretprobe(symbol, prog, nil)
        }

        if err != nil {
            return fmt.Errorf("failed to attach %s: %v", progName, err)
        }

        l.links = append(l.links, kp)
    }

    // Initialize perf reader if not already done
    if l.reader == nil {
        eventsMap := collection.Maps["events"]
        if eventsMap == nil {
            return fmt.Errorf("events map not found")
        }

        reader, err := perf.NewReader(eventsMap, os.Getpagesize()*64)
        if err != nil {
            return fmt.Errorf("failed to create perf reader: %v", err)
        }

        l.reader = reader
    }

    return nil
}

// LoadNetworkSyscallPrograms loads network system call monitoring eBPF programs
func (l *EBPFLoader) LoadNetworkSyscallPrograms() error {
    // Network syscalls are handled in the network programs
    // This can be extended for more granular network syscall monitoring
    return nil
}

// LoadPerformancePrograms loads performance monitoring eBPF programs
func (l *EBPFLoader) LoadPerformancePrograms() error {
    // Load compiled eBPF program
    spec, err := ebpf.LoadCollectionSpec("bin/performance.o")
    if err != nil {
        return fmt.Errorf("failed to load performance collection spec: %v", err)
    }

    collection, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("failed to create performance collection: %v", err)
    }

    if l.collection == nil {
        l.collection = collection
    }

    // Attach kprobes for performance monitoring
    programs := map[string]string{
        "kprobe_do_fork":    "do_fork",
        "kretprobe_do_fork": "do_fork",
        "kprobe_schedule":   "schedule",
        "kretprobe_schedule": "schedule",
        "kprobe___kmalloc":  "__kmalloc",
        "kprobe_kfree":      "kfree",
    }

    for progName, symbol := range programs {
        prog := collection.Programs[progName]
        if prog == nil {
            return fmt.Errorf("program %s not found", progName)
        }

        var kp link.Link
        var err error

        if progName[:7] == "kprobe_" {
            kp, err = link.Kprobe(symbol, prog, nil)
        } else if progName[:9] == "kretprobe_" {
            kp, err = link.Kretprobe(symbol, prog, nil)
        }

        if err != nil {
            return fmt.Errorf("failed to attach %s: %v", progName, err)
        }

        l.links = append(l.links, kp)
    }

    // Initialize perf reader if not already done
    if l.reader == nil {
        eventsMap := collection.Maps["events"]
        if eventsMap == nil {
            return fmt.Errorf("events map not found")
        }

        reader, err := perf.NewReader(eventsMap, os.Getpagesize()*64)
        if err != nil {
            return fmt.Errorf("failed to create perf reader: %v", err)
        }

        l.reader = reader
    }

    return nil
}

// ReadEvents reads events from eBPF programs
func (l *EBPFLoader) ReadEvents(eventChan chan<- []byte) error {
    if l.reader == nil {
        return fmt.Errorf("perf reader not initialized")
    }

    for {
        record, err := l.reader.Read()
        if err != nil {
            if err == perf.ErrClosed {
                return nil
            }
            return fmt.Errorf("failed to read perf event: %v", err)
        }

        // Copy data to avoid race conditions
        data := make([]byte, len(record.RawSample))
        copy(data, record.RawSample)
        eventChan <- data
    }
}

// Close cleans up resources
func (l *EBPFLoader) Close() {
    // Close all links
    for _, link := range l.links {
        if link != nil {
            link.Close()
        }
    }

    // Close perf reader
    if l.reader != nil {
        l.reader.Close()
    }

    // Close collection
    if l.collection != nil {
        l.collection.Close()
    }
}

// GetProgramStats returns statistics about loaded programs
func (l *EBPFLoader) GetProgramStats() map[string]*ebpf.ProgramInfo {
    stats := make(map[string]*ebpf.ProgramInfo)
    
    if l.collection != nil {
        for name, prog := range l.collection.Programs {
            if info, err := prog.Info(); err == nil {
                stats[name] = info
            }
        }
    }
    
    return stats
}