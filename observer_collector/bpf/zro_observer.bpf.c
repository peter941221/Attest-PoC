#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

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
    __u64 operation_id;
    __u64 syscall_id;
    __s64 syscall_result;
    __u64 origin_generation;
    __u32 phase;
    __u32 descriptor_kind;
    __u64 network_namespace_inode;
    __u64 socket_namespace_inode;
};

struct request_state {
    __u32 active;
    __u32 root_pid;
    __u64 generation;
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
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct request_state);
} request_control SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} event_sequence SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} owned_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct observer_event);
} pending_syscalls SEC(".maps");

static __always_inline void increment_lost_events(void) {
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&stats, &key);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

static __always_inline int owned_pid(__u32 pid) {
    return bpf_map_lookup_elem(&owned_pids, &pid) != 0;
}

static __always_inline int enter_observation(__u32 pid, struct request_state *snapshot) {
    if (!owned_pid(pid))
        return 0;
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&inflight, &key);
    if (!counter)
        return 0;
    __sync_fetch_and_add(counter, 1);
    struct request_state *state = bpf_map_lookup_elem(&request_control, &key);
    if (!state) {
        __sync_fetch_and_sub(counter, 1);
        return 0;
    }
    *snapshot = *state;
    return 1;
}

static __always_inline void leave_observation(void) {
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&inflight, &key);
    if (counter)
        __sync_fetch_and_sub(counter, 1);
}

static __always_inline __u64 next_counter(__u32 key) {
    __u64 *counter = bpf_map_lookup_elem(&event_sequence, &key);
    return counter ? __sync_fetch_and_add(counter, 1) : 0;
}

static __always_inline void emit_frame(struct observer_event *frame, const struct request_state *state) {
    frame->sequence = next_counter(state->active == 1 ? 0 : 1);
    frame->request_generation = state->active == 1 ? state->generation : 0;
    frame->monotonic_ns = bpf_ktime_get_ns();
    frame->reserved = state->active == 2 ? 1 : 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    frame->network_namespace_inode = BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
    struct observer_event *output = bpf_ringbuf_reserve(&events, sizeof(*output), 0);
    if (!output) {
        increment_lost_events();
        return;
    }
    *output = *frame;
    bpf_ringbuf_submit(output, 0);
}

static __always_inline void read_address(struct observer_event *event, const void *address, __u64 length) {
    __u16 family = 0;
    const char *bytes = address;
    if (!address || length < 2 || bpf_probe_read_user(&family, 2, bytes) != 0) {
        increment_lost_events();
        return;
    }
    event->address_family = family;
    if (family == 2 && length >= 8) {
        if (bpf_probe_read_user(&event->remote_port, 2, bytes + 2) != 0 ||
            bpf_probe_read_user(&event->remote_ipv4, 4, bytes + 4) != 0)
            increment_lost_events();
    } else if (family == 10 && length >= 24) {
        if (bpf_probe_read_user(&event->remote_port, 2, bytes + 2) != 0 ||
            bpf_probe_read_user(event->remote_ipv6, 16, bytes + 8) != 0)
            increment_lost_events();
    }
}

static __always_inline __u32 classify_descriptor(__u64 descriptor, struct observer_event *event) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct fdtable *table = BPF_CORE_READ(task, files, fdt);
    __u32 maximum = BPF_CORE_READ(table, max_fds);
    if (descriptor >= maximum || descriptor >= (1 << 20))
        return 0;
    struct file **entries = BPF_CORE_READ(table, fd);
    struct file *file = 0;
    if (bpf_probe_read_kernel(&file, sizeof(file), entries + descriptor) != 0 || !file)
        return 0;
    __u32 mode = BPF_CORE_READ(file, f_inode, i_mode) & 0170000;
    if (mode == 0100000 || mode == 0060000)
        return 1;
    if (mode == 0140000) {
        struct socket *socket = (struct socket *)BPF_CORE_READ(file, private_data);
        struct sock *connection = BPF_CORE_READ(socket, sk);
        __u16 family = BPF_CORE_READ(connection, __sk_common.skc_family);
        event->address_family = family;
        if (family == 16) {
            event->socket_namespace_inode = BPF_CORE_READ(connection, __sk_common.skc_net.net, ns.inum);
            return 7;
        }
        if (family == 1)
            return 2;
        if (family == 2 || family == 10) {
            event->socket_namespace_inode = BPF_CORE_READ(connection, __sk_common.skc_net.net, ns.inum);
            event->remote_port = BPF_CORE_READ(connection, __sk_common.skc_dport);
            event->remote_ipv4 = BPF_CORE_READ(connection, __sk_common.skc_daddr);
            if (family == 10 && BPF_CORE_READ_INTO(&event->remote_ipv6, connection, __sk_common.skc_v6_daddr) != 0)
                increment_lost_events();
            return 3;
        }
        return 0;
    }
    if (mode == 0020000) {
        __u32 device = BPF_CORE_READ(file, f_inode, i_rdev);
        if ((device >> 20) == 1 && ((device & 0xfffff) == 3 || (device & 0xfffff) == 5))
            return 4;
    }
    if (mode == 0010000)
        return 5;
    return 6;
}

SEC("raw_tracepoint/sched_process_fork")
int observe_fork(struct bpf_raw_tracepoint_args *context) {
    struct task_struct *parent = (struct task_struct *)context->args[0];
    struct task_struct *child = (struct task_struct *)context->args[1];
    __u32 parent_pid = BPF_CORE_READ(parent, pid);
    __u32 child_pid = BPF_CORE_READ(child, pid);
    struct request_state state;
    if (!enter_observation(parent_pid, &state))
        return 0;
    __u64 ownership = 1;
    if (bpf_map_update_elem(&owned_pids, &child_pid, &ownership, BPF_ANY) != 0)
        increment_lost_events();
    struct observer_event event = {};
    event.pid = parent_pid;
    event.parent_pid = parent_pid;
    event.kind = 1;
    event.value = child_pid;
    emit_frame(&event, &state);
    leave_observation();
    return 0;
}

SEC("raw_tracepoint/sched_process_exec")
int observe_exec(struct bpf_raw_tracepoint_args *context) {
    struct observer_event event = {};
    event.pid = (__u32)bpf_get_current_pid_tgid();
    struct request_state state;
    if (!enter_observation(event.pid, &state))
        return 0;
    event.kind = 2;
    emit_frame(&event, &state);
    leave_observation();
    return 0;
}

SEC("raw_tracepoint/sched_process_exit")
int observe_exit(struct bpf_raw_tracepoint_args *context) {
    struct observer_event event = {};
    event.pid = (__u32)bpf_get_current_pid_tgid();
    struct request_state state;
    if (!enter_observation(event.pid, &state))
        return 0;
    if (bpf_map_lookup_elem(&pending_syscalls, &event.pid)) {
        increment_lost_events();
        bpf_map_delete_elem(&pending_syscalls, &event.pid);
    }
    event.kind = 3;
    emit_frame(&event, &state);
    bpf_map_delete_elem(&owned_pids, &event.pid);
    leave_observation();
    return 0;
}

SEC("raw_tracepoint/sys_enter")
int observe_syscall(struct bpf_raw_tracepoint_args *context) {
    __u32 pid = (__u32)bpf_get_current_pid_tgid();
    struct request_state state;
    if (!enter_observation(pid, &state))
        return 0;
    struct pt_regs *registers = (struct pt_regs *)context->args[0];
    struct observer_event event = {};
    event.pid = pid;
    event.syscall_id = context->args[1];
    event.value = PT_REGS_PARM1_CORE_SYSCALL(registers);
    __u64 argument_two = PT_REGS_PARM2_CORE_SYSCALL(registers);
    __u64 argument_three = PT_REGS_PARM3_CORE_SYSCALL(registers);
    __u64 argument_four = PT_REGS_PARM4_CORE_SYSCALL(registers);
    __u64 argument_five = PT_REGS_PARM5_CORE_SYSCALL(registers);
    __u64 argument_six = PT_REGS_PARM6_CORE_SYSCALL(registers);
    switch (event.syscall_id) {
    case 1: case 20:
        event.kind = 11;
        event.auxiliary = argument_three;
        event.descriptor_kind = classify_descriptor(event.value, &event);
        break;
    case 18: case 296: case 328:
        event.kind = 12;
        event.auxiliary = argument_three;
        event.descriptor_kind = classify_descriptor(event.value, &event);
        break;
    case 2:
        event.kind = 10;
        event.flags = argument_two;
        break;
    case 85:
        event.kind = 10;
        event.flags = 0x241;
        break;
    case 257:
        event.kind = 10;
        event.flags = argument_three;
        break;
    case 437: {
        __u64 flags = 0;
        event.kind = 10;
        if (argument_four < 8 || bpf_probe_read_user(&flags, 8, (void *)argument_three) != 0)
            increment_lost_events();
        event.flags = flags;
        break;
    }
    case 82: case 264: case 316:
        event.kind = 13;
        break;
    case 87: case 263:
        event.kind = 14;
        break;
    case 42:
        event.kind = 20;
        event.descriptor_kind = classify_descriptor(event.value, &event);
        read_address(&event, (void *)argument_two, argument_three);
        break;
    case 49:
        event.kind = 21;
        event.descriptor_kind = classify_descriptor(event.value, &event);
        break;
    case 41:
        if (event.value != 16)
            goto finish;
        event.kind = 25;
        event.address_family = 16;
        event.flags = argument_two;
        event.auxiliary = argument_three;
        break;
    case 50:
        event.kind = 22;
        break;
    case 43: case 288:
        event.kind = 23;
        break;
    case 44:
        event.kind = 24;
        event.auxiliary = argument_three;
        event.descriptor_kind = classify_descriptor(event.value, &event);
        if (argument_five)
            read_address(&event, (void *)argument_five, argument_six);
        break;
    case 46: {
        event.kind = 24;
        event.descriptor_kind = classify_descriptor(event.value, &event);
        struct user_msghdr message = {};
        if (bpf_probe_read_user(&message, sizeof(message), (void *)argument_two) != 0)
            increment_lost_events();
        else if (message.msg_name)
            read_address(&event, message.msg_name, message.msg_namelen);
        break;
    }
    case 9:
        if (!(argument_three & 2) || !(argument_four & 1) || (argument_four & 0x20))
            goto finish;
        event.descriptor_kind = classify_descriptor(argument_five, &event);
        if (event.descriptor_kind != 1)
            goto finish;
        event.kind = 90;
        break;
    case 40: case 275: case 276: case 278: case 307: case 326: case 425: case 426:
        event.kind = 90;
        break;
    default:
        goto finish;
    }
    event.phase = 1;
    event.operation_id = next_counter(2) + 1;
    event.origin_generation = state.active == 1 ? state.generation : 0;
    if (bpf_map_lookup_elem(&pending_syscalls, &pid))
        increment_lost_events();
    if (bpf_map_update_elem(&pending_syscalls, &pid, &event, BPF_ANY) != 0)
        increment_lost_events();
    emit_frame(&event, &state);
finish:
    leave_observation();
    return 0;
}

SEC("raw_tracepoint/sys_exit")
int observe_syscall_return(struct bpf_raw_tracepoint_args *context) {
    __u32 pid = (__u32)bpf_get_current_pid_tgid();
    struct request_state state;
    if (!enter_observation(pid, &state))
        return 0;
    struct observer_event *pending = bpf_map_lookup_elem(&pending_syscalls, &pid);
    if (pending) {
        struct observer_event event = *pending;
        event.phase = 2;
        event.syscall_result = (__s64)context->args[1];
        emit_frame(&event, &state);
        bpf_map_delete_elem(&pending_syscalls, &pid);
    }
    leave_observation();
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
