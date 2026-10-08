#ifndef ZRO_NETLINK_QUERY_H
#define ZRO_NETLINK_QUERY_H

struct zro_netlink_query {
    unsigned int length;
    unsigned short type;
    unsigned short flags;
    unsigned int sequence;
    unsigned int sender;
    unsigned char family;
    unsigned char padding[3];
};

#define ZRO_SOCK_RAW 2
#define ZRO_SOCK_DGRAM 3
#define ZRO_SOCK_CLOEXEC 0x80000

static inline __attribute__((always_inline)) int zro_netlink_socket_type_allowed(unsigned int type) {
    unsigned int base = type & ~ZRO_SOCK_CLOEXEC;
    return base == ZRO_SOCK_RAW && (type & ZRO_SOCK_CLOEXEC);
}

static inline __attribute__((always_inline)) int zro_netlink_query_allowed(const struct zro_netlink_query *query, unsigned int bytes) {
    return bytes == 20 && query->length == 20 &&
        (query->type == 18 || query->type == 22) && query->flags == 0x301 &&
        query->sender == 0 && query->family == 0 && query->padding[0] == 0 &&
        query->padding[1] == 0 && query->padding[2] == 0;
}

#endif
