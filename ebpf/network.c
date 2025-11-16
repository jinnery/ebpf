#include "common.h"

char LICENSE[] SEC("license") = "GPL";

SEC("kprobe/tcp_v4_connect")
int kprobe_tcp_v4_connect(struct pt_regs *ctx)
{
    __u32 pid, tid;
    struct network_conn_event event = {0};
    
    get_pid_tid(&pid, &tid);
    
    // Fill event data
    event.timestamp = get_timestamp();
    event.pid = pid;
    event.tid = tid;
    event.protocol = IPPROTO_TCP;
    event.state = 0; // Connecting
    event.saddr = 0;
    event.daddr = 0;
    event.sport = 0;
    event.dport = 0;
    
    // Get command name
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    get_comm_task(task, event.comm);
    
    // Send event
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}