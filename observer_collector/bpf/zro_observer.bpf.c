#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct observer_event {
    __u64 sequence;
    __u64 request_generation;
    __u64 monotonic_ns;
    __u64 value;
    __u64 auxiliary;
    __u32 pid;
    __u32 parent_pid;
    __u32 kind;
    __u32 flags;
    __u32 address_family;
    __u32 remote_ipv4;
    __u16 remote_port;
    __u16 reserved;
    __u8 remote_ipv6[16];
};

struct request_state {
    __u32 active;
    __u32 root_pid;
    __u64 generation;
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

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct request_state);
} request_control SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} event_sequence SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} owned_pids SEC(".maps");

static __always_inline void increment_lost_events(void) {
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&stats, &key);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

static __always_inline struct request_state *active_request(void) {
    __u32 key = 0;
    struct request_state *state = bpf_map_lookup_elem(&request_control, &key);
    if (!state || state->active == 0)
        return 0;
    return state;
}

static __always_inline int owned_pid(__u32 pid) {
    struct request_state *state = active_request();
    __u64 *generation = bpf_map_lookup_elem(&owned_pids, &pid);
    return state && generation != 0 && *generation == state->generation;
}

static __always_inline __u64 next_sequence(void) {
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&event_sequence, &key);
    if (!counter)
        return 0;
    return __sync_fetch_and_add(counter, 1);
}

static __always_inline int emit_event(__u32 kind, __u64 value, __u64 auxiliary, __u32 parent_pid, __u32 flags) {
    struct observer_event *event;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    struct request_state *state = active_request();
    if (!state || !owned_pid(pid))
        return 0;
    __u64 sequence = next_sequence();
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        increment_lost_events();
        return 0;
    }
    event->sequence = sequence;
    event->request_generation = state->generation;
    event->monotonic_ns = bpf_ktime_get_ns();
    event->value = value;
    event->auxiliary = auxiliary;
    event->pid = pid;
    event->parent_pid = parent_pid;
    event->kind = kind;
    event->flags = flags;
    event->address_family = 0;
    event->remote_ipv4 = 0;
    event->remote_port = 0;
    event->reserved = 0;
    __builtin_memset(event->remote_ipv6, 0, sizeof(event->remote_ipv6));
    bpf_ringbuf_submit(event, 0);
    return 0;
}

static __always_inline int emit_network_event(__u32 kind, const void *address, __u64 address_length) {
    struct observer_event *event;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    struct request_state *state = active_request();
    if (!state || !owned_pid(pid))
        return 0;
    __u64 sequence = next_sequence();
    __u16 family = 0;
    const char *address_bytes = address;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        increment_lost_events();
        return 0;
    }
    event->sequence = sequence;
    event->request_generation = state->generation;
    event->monotonic_ns = bpf_ktime_get_ns();
    event->value = 0;
    event->auxiliary = address_length;
    event->pid = pid;
    event->parent_pid = 0;
    event->kind = kind;
    event->flags = 0;
    event->address_family = 0;
    event->remote_ipv4 = 0;
    event->remote_port = 0;
    event->reserved = 0;
    __builtin_memset(event->remote_ipv6, 0, sizeof(event->remote_ipv6));

    if (address && address_length >= sizeof(family) &&
        bpf_probe_read_user(&family, sizeof(family), address_bytes) == 0) {
        event->address_family = family;
        if (family == 2 && address_length >= 8) {
            bpf_probe_read_user(&event->remote_port, sizeof(event->remote_port), address_bytes + 2);
            bpf_probe_read_user(&event->remote_ipv4, sizeof(event->remote_ipv4), address_bytes + 4);
        } else if (family == 10 && address_length >= 24) {
            bpf_probe_read_user(&event->remote_port, sizeof(event->remote_port), address_bytes + 2);
            bpf_probe_read_user(event->remote_ipv6, sizeof(event->remote_ipv6), address_bytes + 8);
        }
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int observe_fork(struct trace_event_raw_sched_process_fork *context) {
    __u64 generation = 0;
    struct request_state *state = active_request();
    int result = emit_event(EVENT_PROCESS_FORK, context->child_pid, 0, context->parent_pid, 0);
    if (state && owned_pid(context->parent_pid)) {
        generation = state->generation;
        bpf_map_update_elem(&owned_pids, &context->child_pid, &generation, BPF_ANY);
    }
    return result;
}

SEC("tracepoint/sched/sched_process_exec")
int observe_exec(struct trace_event_raw_sched_process_exec *context) {
    return emit_event(EVENT_PROCESS_EXEC, context->pid, 0, 0, 0);
}

SEC("tracepoint/sched/sched_process_exit")
int observe_exit(struct trace_event_raw_sched_process_template *context) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    int result = emit_event(EVENT_PROCESS_EXIT, 0, 0, 0, 0);
    bpf_map_delete_elem(&owned_pids, &pid);
    return result;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int observe_connect(struct trace_event_raw_sys_enter *context) {
    return emit_network_event(EVENT_NETWORK_CONNECT, (const void *)context->args[1], context->args[2]);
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
