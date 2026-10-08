#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "netlink_query.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} protected_namespace SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} guard_counts SEC(".maps");

static __always_inline __u64 target_namespace(void) {
    __u32 key = 0;
    __u64 *target = bpf_map_lookup_elem(&protected_namespace, &key);
    return target ? *target : 0;
}

static __always_inline __u64 task_namespace(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    return BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
}

static __always_inline int deny_query(void) {
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&guard_counts, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
    return -1;
}

static __always_inline int socket_scope(struct sock *connection) {
    __u64 target = target_namespace();
    if (!target || !connection || BPF_CORE_READ(connection, __sk_common.skc_family) != 16)
        return 0;
    __u64 socket_namespace = BPF_CORE_READ(connection, __sk_common.skc_net.net, ns.inum);
    __u64 current_namespace = task_namespace();
    if (current_namespace != target && socket_namespace != target)
        return 0;
    if (current_namespace != target || socket_namespace != target || BPF_CORE_READ_BITFIELD_PROBED(connection, sk_protocol) != 0)
        return -1;
    return 1;
}

static __always_inline int kernel_destination(struct sockaddr *address, int length) {
    struct sockaddr_nl destination = {};
    if (!address || length != sizeof(destination) || bpf_probe_read_kernel(&destination, sizeof(destination), address) != 0)
        return 0;
    return destination.nl_family == 16 && destination.nl_pad == 0 && destination.nl_pid == 0 && destination.nl_groups == 0;
}

SEC("lsm/socket_create")
int BPF_PROG(guard_socket_create, int family, int type, int protocol, int kern, int previous) {
    if (previous)
        return previous;
    if (!kern && family == 16 && target_namespace() && task_namespace() == target_namespace() &&
        (protocol != 0 || !zro_netlink_socket_type_allowed(type)))
        return deny_query();
    return 0;
}

SEC("lsm/socket_bind")
int BPF_PROG(guard_socket_bind, struct socket *socket, struct sockaddr *address, int length, int previous) {
    if (previous)
        return previous;
    int scope = socket_scope(BPF_CORE_READ(socket, sk));
    if (scope < 0 || (scope > 0 && !kernel_destination(address, length)))
        return deny_query();
    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(guard_socket_connect, struct socket *socket, struct sockaddr *address, int length, int previous) {
    if (previous)
        return previous;
    int scope = socket_scope(BPF_CORE_READ(socket, sk));
    if (scope < 0 || (scope > 0 && !kernel_destination(address, length)))
        return deny_query();
    return 0;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(guard_socket_destination, struct socket *socket, struct msghdr *message, int size, int previous) {
    if (previous)
        return previous;
    struct sock *connection = BPF_CORE_READ(socket, sk);
    int scope = socket_scope(connection);
    if (!scope)
        return 0;
    if (scope < 0)
        return deny_query();
    void *address = BPF_CORE_READ(message, msg_name);
    if (address) {
        if (!kernel_destination(address, BPF_CORE_READ(message, msg_namelen)))
            return deny_query();
    } else {
        struct netlink_sock *netlink = (struct netlink_sock *)connection;
        if (BPF_CORE_READ(netlink, dst_portid) != 0 || BPF_CORE_READ(netlink, dst_group) != 0)
            return deny_query();
    }
    return 0;
}


SEC("lsm/socket_setsockopt")
int BPF_PROG(guard_socket_options, struct socket *socket, int level, int option, int previous) {
    if (previous)
        return previous;
    if (socket_scope(BPF_CORE_READ(socket, sk)) != 0)
        return deny_query();
    return 0;
}

SEC("lsm/netlink_send")
int BPF_PROG(guard_netlink_query, struct sock *connection, struct sk_buff *buffer, int previous) {
    if (previous)
        return previous;
    int scope = socket_scope(connection);
    if (!scope)
        return 0;
    if (scope < 0)
        return deny_query();
    struct zro_netlink_query query = {};
    unsigned int bytes = BPF_CORE_READ(buffer, len);
    if (bytes != sizeof(query) || bpf_probe_read_kernel(&query, sizeof(query), BPF_CORE_READ(buffer, data)) != 0 ||
        !zro_netlink_query_allowed(&query, bytes))
        return deny_query();
    __u32 key = 1;
    __u64 *count = bpf_map_lookup_elem(&guard_counts, &key);
    if (!count)
        return deny_query();
    __sync_fetch_and_add(count, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
