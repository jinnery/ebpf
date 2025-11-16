package events

import (
    "encoding/binary"
    "fmt"
    "time"
)

// Event types
const (
    EventNetworkConn     = 1
    EventNetworkPacket   = 2
    EventSyscallOpen     = 3
    EventSyscallRead     = 4
    EventSyscallWrite    = 5
    EventSyscallConnect  = 6
    EventPerfFunction    = 7
    EventPerfMemory      = 8
)

// Event represents a generic eBPF event
type Event struct {
    Type      int       `json:"type"`
    Timestamp time.Time `json:"timestamp"`
    PID       uint32    `json:"pid"`
    TID       uint32    `json:"tid"`
    Comm      string    `json:"comm"`
    Data      interface{} `json:"data"`
}

// NetworkConnEvent represents a network connection event
type NetworkConnEvent struct {
    Protocol uint8  `json:"protocol"`
    SAddr    string `json:"saddr"`
    DAddr    string `json:"daddr"`
    SPort    uint16 `json:"sport"`
    DPort    uint16 `json:"dport"`
    State    uint8  `json:"state"`
}

// NetworkPacketEvent represents a network packet event
type NetworkPacketEvent struct {
    Protocol uint8  `json:"protocol"`
    Len      uint32 `json:"len"`
    SAddr    string `json:"saddr"`
    DAddr    string `json:"daddr"`
    SPort    uint16 `json:"sport"`
    DPort    uint16 `json:"dport"`
    Flags    uint8  `json:"flags"`
}

// SyscallEvent represents a system call event
type SyscallEvent struct {
    SyscallNr uint32 `json:"syscall_nr"`
    Ret       int64  `json:"ret"`
    Filename  string `json:"filename"`
    Size      uint64 `json:"size"`
}

// PerfFunctionEvent represents a performance function event
type PerfFunctionEvent struct {
    Function   string `json:"function"`
    DurationNs uint64 `json:"duration_ns"`
    Count      uint64 `json:"count"`
}

// PerfMemoryEvent represents a performance memory event
type PerfMemoryEvent struct {
    AllocatedBytes uint64 `json:"allocated_bytes"`
    FreedBytes     uint64 `json:"freed_bytes"`
    CurrentUsage   uint64 `json:"current_usage"`
}

// ParseEvent parses raw eBPF event data
func ParseEvent(data []byte) (*Event, error) {
    if len(data) < 8 {
        return nil, fmt.Errorf("event data too short")
    }

    // Read event type and data length
    eventType := binary.LittleEndian.Uint32(data[0:4])
    dataLen := binary.LittleEndian.Uint32(data[4:8])

    if len(data) < int(dataLen)+8 {
        return nil, fmt.Errorf("incomplete event data")
    }

    event := &Event{
        Type:      int(eventType),
        Timestamp: time.Now(), // Will be updated from eBPF timestamp
    }

    // Parse based on event type
    switch eventType {
    case EventNetworkConn:
        return parseNetworkConnEvent(event, data[8:])
    case EventNetworkPacket:
        return parseNetworkPacketEvent(event, data[8:])
    case EventSyscallOpen, EventSyscallRead, EventSyscallWrite, EventSyscallConnect:
        return parseSyscallEvent(event, data[8:])
    case EventPerfFunction:
        return parsePerfFunctionEvent(event, data[8:])
    case EventPerfMemory:
        return parsePerfMemoryEvent(event, data[8:])
    default:
        return nil, fmt.Errorf("unknown event type: %d", eventType)
    }
}

func parseNetworkConnEvent(event *Event, data []byte) (*Event, error) {
    if len(data) < 64 {
        return nil, fmt.Errorf("network conn event data too short")
    }

    // Read timestamp
    timestamp := binary.LittleEndian.Uint64(data[0:8])
    event.Timestamp = time.Unix(0, int64(timestamp))

    // Read PID/TID
    event.PID = binary.LittleEndian.Uint32(data[8:12])
    event.TID = binary.LittleEndian.Uint32(data[12:16])

    // Read command name
    comm := string(data[16:32])
    event.Comm = trimString(comm)

    // Read network data
    saddr := binary.LittleEndian.Uint32(data[32:36])
    daddr := binary.LittleEndian.Uint32(data[36:40])
    sport := binary.LittleEndian.Uint16(data[40:42])
    dport := binary.LittleEndian.Uint16(data[42:44])
    protocol := data[44]
    state := data[45]

    netEvent := &NetworkConnEvent{
        Protocol: protocol,
        SAddr:    int2ip(saddr),
        DAddr:    int2ip(daddr),
        SPort:    sport,
        DPort:    dport,
        State:    state,
    }

    event.Data = netEvent
    return event, nil
}

func parseNetworkPacketEvent(event *Event, data []byte) (*Event, error) {
    if len(data) < 64 {
        return nil, fmt.Errorf("network packet event data too short")
    }

    // Read timestamp
    timestamp := binary.LittleEndian.Uint64(data[0:8])
    event.Timestamp = time.Unix(0, int64(timestamp))

    // Read PID/TID
    event.PID = binary.LittleEndian.Uint32(data[8:12])
    event.TID = binary.LittleEndian.Uint32(data[12:16])

    // Read command name
    comm := string(data[16:32])
    event.Comm = trimString(comm)

    // Read packet data
    len := binary.LittleEndian.Uint32(data[32:36])
    saddr := binary.LittleEndian.Uint32(data[36:40])
    daddr := binary.LittleEndian.Uint32(data[40:44])
    sport := binary.LittleEndian.Uint16(data[44:46])
    dport := binary.LittleEndian.Uint16(data[46:48])
    protocol := data[48]
    flags := data[49]

    packetEvent := &NetworkPacketEvent{
        Protocol: protocol,
        Len:      len,
        SAddr:    int2ip(saddr),
        DAddr:    int2ip(daddr),
        SPort:    sport,
        DPort:    dport,
        Flags:    flags,
    }

    event.Data = packetEvent
    return event, nil
}

func parseSyscallEvent(event *Event, data []byte) (*Event, error) {
    if len(data) < 296 {
        return nil, fmt.Errorf("syscall event data too short")
    }

    // Read timestamp
    timestamp := binary.LittleEndian.Uint64(data[0:8])
    event.Timestamp = time.Unix(0, int64(timestamp))

    // Read PID/TID
    event.PID = binary.LittleEndian.Uint32(data[8:12])
    event.TID = binary.LittleEndian.Uint32(data[12:16])

    // Read command name
    comm := string(data[16:32])
    event.Comm = trimString(comm)

    // Read syscall data
    syscallNr := binary.LittleEndian.Uint32(data[32:36])
    ret := int64(binary.LittleEndian.Uint64(data[36:44]))
    filename := string(data[44:300])
    size := binary.LittleEndian.Uint64(data[300:308])

    syscallEvent := &SyscallEvent{
        SyscallNr: syscallNr,
        Ret:       ret,
        Filename:  trimString(filename),
        Size:      size,
    }

    event.Data = syscallEvent
    return event, nil
}

func parsePerfFunctionEvent(event *Event, data []byte) (*Event, error) {
    if len(data) < 104 {
        return nil, fmt.Errorf("perf function event data too short")
    }

    // Read timestamp
    timestamp := binary.LittleEndian.Uint64(data[0:8])
    event.Timestamp = time.Unix(0, int64(timestamp))

    // Read PID/TID
    event.PID = binary.LittleEndian.Uint32(data[8:12])
    event.TID = binary.LittleEndian.Uint32(data[12:16])

    // Read command name
    comm := string(data[16:32])
    event.Comm = trimString(comm)

    // Read function data
    function := string(data[32:96])
    duration := binary.LittleEndian.Uint64(data[96:104])

    perfEvent := &PerfFunctionEvent{
        Function:   trimString(function),
        DurationNs: duration,
        Count:      1,
    }

    event.Data = perfEvent
    return event, nil
}

func parsePerfMemoryEvent(event *Event, data []byte) (*Event, error) {
    if len(data) < 56 {
        return nil, fmt.Errorf("perf memory event data too short")
    }

    // Read timestamp
    timestamp := binary.LittleEndian.Uint64(data[0:8])
    event.Timestamp = time.Unix(0, int64(timestamp))

    // Read PID/TID
    event.PID = binary.LittleEndian.Uint32(data[8:12])
    event.TID = binary.LittleEndian.Uint32(data[12:16])

    // Read command name
    comm := string(data[16:32])
    event.Comm = trimString(comm)

    // Read memory data
    allocated := binary.LittleEndian.Uint64(data[32:40])
    freed := binary.LittleEndian.Uint64(data[40:48])
    current := binary.LittleEndian.Uint64(data[48:56])

    memEvent := &PerfMemoryEvent{
        AllocatedBytes: allocated,
        FreedBytes:     freed,
        CurrentUsage:   current,
    }

    event.Data = memEvent
    return event, nil
}

// Helper functions
func int2ip(ip uint32) string {
    return fmt.Sprintf("%d.%d.%d.%d",
        byte(ip), byte(ip>>8), byte(ip>>16), byte(ip>>24))
}

func trimString(s string) string {
    if len(s) == 0 {
        return ""
    }
    
    // Find null terminator
    for i, c := range s {
        if c == 0 {
            return s[:i]
        }
    }
    return s
}