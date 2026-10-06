#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct observer_event {
    __u64 monotonic_ns;
    __u64 value;
    __u64 auxiliary;
    __u32 pid;
    __u32 parent_pid;
    __u32 kind;
    __u32 flags;
};

enum observer_event_kind {
    EVENT_PROCESS_FORK = 1,
    EVENT_PROCESS_EXEC = 2,
    EVENT_PROCESS_EXIT = 3,
    EVENT_FILE_OPEN_WRITE_INTENT = 10,
    EVENT_FILE_WRITE = 11,
    EVENT_FILE_PWRITE = 12,
    EVENT_FILE_RENAME = 13,
    EVENT_FILE_UNLINK = 14,
    EVENT_NETWORK_CONNECT = 20,
    EVENT_NETWORK_BIND = 21,
    EVENT_NETWORK_LISTEN = 22,
    EVENT_NETWORK_ACCEPT = 23,
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

static __always_inline int emit_event(__u32 kind, __u64 value, __u64 auxiliary, __u32 parent_pid, __u32 flags) {
    struct observer_event *event;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;
    event->monotonic_ns = bpf_ktime_get_ns();
    event->value = value;
    event->auxiliary = auxiliary;
    event->pid = pid_tgid >> 32;
    event->parent_pid = parent_pid;
    event->kind = kind;
    event->flags = flags;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int observe_fork(struct trace_event_raw_sched_process_fork *context) {
    return emit_event(EVENT_PROCESS_FORK, context->child_pid, 0, context->parent_pid, 0);
}

SEC("tracepoint/sched/sched_process_exec")
int observe_exec(struct trace_event_raw_sched_process_exec *context) {
    return emit_event(EVENT_PROCESS_EXEC, context->pid, 0, 0, 0);
}

SEC("tracepoint/sched/sched_process_exit")
int observe_exit(struct trace_event_raw_sched_process_exit *context) {
    return emit_event(EVENT_PROCESS_EXIT, 0, 0, 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int observe_connect(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_NETWORK_CONNECT, context->args[1], context->args[2], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_bind")
int observe_bind(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_NETWORK_BIND, context->args[1], context->args[2], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_listen")
int observe_listen(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_NETWORK_LISTEN, context->args[0], context->args[1], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_accept4")
int observe_accept(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_NETWORK_ACCEPT, context->args[0], context->args[1], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int observe_openat(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_FILE_OPEN_WRITE_INTENT, context->args[0], context->args[2], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_write")
int observe_write(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_FILE_WRITE, context->args[0], context->args[2], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_pwrite64")
int observe_pwrite(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_FILE_PWRITE, context->args[0], context->args[2], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int observe_rename(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_FILE_RENAME, context->args[0], context->args[2], 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int observe_unlink(struct trace_event_raw_sys_enter *context) {
    return emit_event(EVENT_FILE_UNLINK, context->args[0], context->args[2], 0, 0);
}

char LICENSE[] SEC("license") = "GPL";
