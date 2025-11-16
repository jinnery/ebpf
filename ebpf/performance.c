#include "common.h"

char LICENSE[] SEC("license") = "GPL";

SEC("kprobe/do_fork")
int kprobe_do_fork(struct pt_regs *ctx)
{
    __u32 pid, tid;
    struct perf_function_event event = {0};
    
    get_pid_tid(&pid, &tid);
    
    // Fill event data
    event.timestamp = get_timestamp();
    event.pid = pid;
    event.tid = tid;
    __builtin_memcpy(event.function, "do_fork", 8);
    event.duration_ns = 0;
    event.count = 1;
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    get_comm_task(task, event.comm);
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

SEC("kprobe/schedule")
int kprobe_schedule(struct pt_regs *ctx)
{
    __u32 pid, tid;
    struct perf_function_event event = {0};
    
    get_pid_tid(&pid, &tid);
    
    // Fill event data
    event.timestamp = get_timestamp();
    event.pid = pid;
    event.tid = tid;
    __builtin_memcpy(event.function, "schedule", 9);
    event.duration_ns = 0;
    event.count = 1;
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    get_comm_task(task, event.comm);
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}