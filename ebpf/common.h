#ifndef COMMON_H
#define COMMON_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/types.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

// Define target architecture
#define __TARGET_ARCH_x86 1

// Syscall numbers
#define __NR_open 2
#define __NR_read 3
#define __NR_write 4
#define __NR_close 5

// Event types
enum event_type {
    EVENT_NETWORK_CONN = 1,
    EVENT_NETWORK_PACKET,
    EVENT_SYSCALL_OPEN,
    EVENT_SYSCALL_READ,
    EVENT_SYSCALL_WRITE,
    EVENT_SYSCALL_CONNECT,
    EVENT_PERF_FUNCTION,
    EVENT_PERF_MEMORY,
};

// Network connection event
struct network_conn_event {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
    char comm[16];
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8 protocol;
    __u8 state;  // TCP state or connection status
};

// Network packet event
struct network_packet_event {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
    __u32 len;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8 protocol;
    __u8 flags;
};

// System call event
struct syscall_event {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
    char comm[16];
    __u32 syscall_nr;
    __u64 ret;
    char filename[256];
    __u64 size;
};

// Performance function event
struct perf_function_event {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
    char comm[16];
    char function[64];
    __u64 duration_ns;
    __u64 count;
};

// Performance memory event
struct perf_memory_event {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
    char comm[16];
    __u64 allocated_bytes;
    __u64 freed_bytes;
    __u64 current_usage;
};

// Common event header
struct event_header {
    __u32 event_type;
    __u32 data_len;
};

// Maximum event size
#define MAX_EVENT_SIZE 4096
#define MAX_FILENAME_LEN 256
#define MAX_COMM_LEN 16
#define MAX_FUNC_LEN 64

// Maps
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(struct network_conn_event));
} conn_tracking SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(__u64));
} start_times SEC(".maps");

// Helper functions
static __always_inline void get_comm_task(struct task_struct *task, char *comm)
{
    // Simple approach for demonstration
    __builtin_memset(comm, 0, MAX_COMM_LEN);
}

static __always_inline __u64 get_timestamp(void)
{
    return bpf_ktime_get_ns();
}

static __always_inline void get_pid_tid(__u32 *pid, __u32 *tid)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    *pid = bpf_get_current_pid_tgid() >> 32;
    *tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
}

#endif /* COMMON_H */