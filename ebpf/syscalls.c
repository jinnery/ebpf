#include "common.h"

char LICENSE[] SEC("license") = "GPL";

SEC("kprobe/do_sys_open")
int BPF_KPROBE(kprobe_do_sys_open)
{
    __u32 pid, tid;
    struct syscall_event event = {0};
    
    get_pid_tid(&pid, &tid);
    
    // Fill event data
    event.timestamp = get_timestamp();
    event.pid = pid;
    event.tid = tid;
    event.syscall_nr = __NR_open;
    event.ret = 0;
    event.size = 0;
    
    // Get command name
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    get_comm_task(task, event.comm);
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}