#ifndef __MACROS_H
#define __MACROS_H

/* Macro per verificare l'accesso alla memoria.
 * Restituisce 1 se l'accesso è valido, 0 altrimenti.
 */
 #define MEM_ACCESS_OK(_addr, _access_size, _mem_start, _mem_end) ({                \
    _Static_assert(sizeof(*(_mem_start)) == 1, "_mem_start deve essere un puntatore a byte"); \
    _Static_assert(sizeof(*(_mem_end)) == 1, "_mem_end deve essere un puntatore a byte");     \
    unsigned char *__addr = (unsigned char *)(_addr);                             \
    unsigned char *__mem_start = (unsigned char *)(_mem_start);                   \
    unsigned char *__mem_end   = (unsigned char *)(_mem_end);                     \
    !(__addr < __mem_start ||                                                     \
      __addr + (_access_size) > __mem_end ||                                       \
      __addr + (_access_size) < __addr);                                           \
})

/* Macro per parsare l'header Ethernet */
#define PARSE_ETH_HDR(_mem_start, _mem_end, _eth_offset, _eth_ptr) ({                         \
    _Static_assert(sizeof(*(_mem_start)) == 1, "_mem_start deve essere un puntatore a byte");   \
    _Static_assert(sizeof(*(_mem_end)) == 1, "_mem_end deve essere un puntatore a byte");       \
    _Static_assert(__builtin_types_compatible_p(typeof(_eth_ptr), struct ethhdr *),             \
                   "_eth_ptr deve essere di tipo struct ethhdr *");                           \
    _Static_assert(__builtin_types_compatible_p(typeof(_eth_offset), int) ||                     \
                   __builtin_types_compatible_p(typeof(_eth_offset), size_t),                     \
                   "_eth_offset deve essere di tipo int o size_t");                             \
    unsigned char *__hdr_ptr = (unsigned char *)(_mem_start) + _eth_offset;                    \
    size_t _eth_hdr_len = 0;                                                                   \
    if (MEM_ACCESS_OK(__hdr_ptr, sizeof(struct ethhdr), _mem_start, _mem_end)) {               \
         _eth_ptr = (struct ethhdr *)__hdr_ptr;                                                \
         _eth_hdr_len = sizeof(struct ethhdr);                                                 \
    }                                                                                          \
    _eth_hdr_len;                                                                              \
})

#define PARSE_ETH_HDR_OR_PASS(_mem_start, _mem_end, _eth_offset, _eth_ptr) ({     \
    size_t __ret = PARSE_ETH_HDR(_mem_start, _mem_end, _eth_offset, _eth_ptr);                  \
    if (__ret <= 0){                                                                            \
        return XDP_PASS;                                                                      \
    }                                                                                           \
    __ret;                                                                                      \
})

#define PARSE_ETH_HDR_OR_DROP(_mem_start, _mem_end, _eth_offset, _eth_ptr) ({     \
    size_t __ret = PARSE_ETH_HDR(_mem_start, _mem_end, _eth_offset, _eth_ptr);                  \
    if (__ret <= 0){                                                                            \
        return XDP_DROP;                                                                      \
    }                                                                                           \
    __ret;                                                                                      \
})


/* Macro per parsare l'header IPv4.
 * La lunghezza viene calcolata dal campo IHL (moltiplicato per 4).
 */
#define PARSE_IPV4_HDR(_mem_start, _mem_end, _ip_offset, _ip_ptr) ({                        \
    _Static_assert(sizeof(*(_mem_start)) == 1, "_mem_start deve essere un puntatore a byte"); \
    _Static_assert(sizeof(*(_mem_end)) == 1, "_mem_end deve essere un puntatore a byte");      \
    _Static_assert(__builtin_types_compatible_p(typeof(_ip_ptr), struct iphdr *),            \
                   "_ip_ptr deve essere di tipo struct iphdr *");                          \
    _Static_assert(__builtin_types_compatible_p(typeof(_ip_offset), int) ||                  \
                   __builtin_types_compatible_p(typeof(_ip_offset), size_t),                  \
                   "_ip_offset deve essere di tipo int o size_t");                          \
    size_t _ip_hdr_len = 0;                                                                    \
    unsigned char *__hdr_ptr = (unsigned char *)(_mem_start) + _ip_offset;                   \
    if (MEM_ACCESS_OK(__hdr_ptr, sizeof(struct iphdr), _mem_start, _mem_end)) {                \
         _ip_ptr = (struct iphdr *)__hdr_ptr;                                                  \
         _ip_hdr_len = _ip_ptr->ihl << 2; /* IHL * 4 */                                        \
         if (_ip_hdr_len < 20 || !MEM_ACCESS_OK(__hdr_ptr, _ip_hdr_len, _mem_start, _mem_end)) { \
             _ip_hdr_len = 0;                                                                  \
         }                                                                                   \
    }                                                                                        \
    _ip_hdr_len;                                                                             \
})

/* Macro per parsare l'header TCP.
 * La lunghezza viene calcolata dal campo doff (moltiplicato per 4).
 */
#define PARSE_TCP_HDR(_mem_start, _mem_end, _tcp_offset, _tcp_ptr) ({                         \
    _Static_assert(sizeof(*(_mem_start)) == 1, "_mem_start deve essere un puntatore a byte");    \
    _Static_assert(sizeof(*(_mem_end)) == 1, "_mem_end deve essere un puntatore a byte");        \
    _Static_assert(__builtin_types_compatible_p(typeof(_tcp_ptr), struct tcphdr *),              \
                   "_tcp_ptr deve essere di tipo struct tcphdr *");                           \
    _Static_assert(__builtin_types_compatible_p(typeof(_tcp_offset), int) ||                     \
                   __builtin_types_compatible_p(typeof(_tcp_offset), size_t),                     \
                   "_tcp_offset deve essere di tipo int o size_t");                            \
    size_t _tcp_hdr_len = 0;                                                                     \
    unsigned char *__hdr_ptr = (unsigned char *)(_mem_start) + _tcp_offset;                      \
    if (MEM_ACCESS_OK(__hdr_ptr, sizeof(struct tcphdr), _mem_start, _mem_end)) {                 \
         _tcp_ptr = (struct tcphdr *)__hdr_ptr;                                                 \
         _tcp_hdr_len = _tcp_ptr->doff << 2;                                                     \
         if (_tcp_hdr_len < 20 || !MEM_ACCESS_OK(__hdr_ptr, _tcp_hdr_len, _mem_start, _mem_end)) { \
             _tcp_hdr_len = 0;                                                                  \
         }                                                                                    \
    }                                                                                           \
    _tcp_hdr_len;                                                                               \
})

/* Macro per parsare l'header UDP (dimensione fissa) */
#define PARSE_UDP_HDR(_mem_start, _mem_end, _udp_offset, _udp_ptr) ({                         \
    _Static_assert(sizeof(*(_mem_start)) == 1, "_mem_start deve essere un puntatore a byte");   \
    _Static_assert(sizeof(*(_mem_end)) == 1, "_mem_end deve essere un puntatore a byte");       \
    _Static_assert(__builtin_types_compatible_p(typeof(_udp_ptr), struct udphdr *),             \
                   "_udp_ptr deve essere di tipo struct udphdr *");                           \
    _Static_assert(__builtin_types_compatible_p(typeof(_udp_offset), int) ||                     \
                   __builtin_types_compatible_p(typeof(_udp_offset), size_t),                     \
                   "_udp_offset deve essere di tipo int o size_t");                             \
    size_t _udp_hdr_len = 0;                                                                     \
    unsigned char *__hdr_ptr = (unsigned char *)(_mem_start) + _udp_offset;                      \
    if (MEM_ACCESS_OK(__hdr_ptr, sizeof(struct udphdr), _mem_start, _mem_end)) {                 \
         _udp_ptr = (struct udphdr *)__hdr_ptr;                                                 \
         _udp_hdr_len = sizeof(struct udphdr);                                                  \
    }                                                                                          \
    _udp_hdr_len;                                                                              \
})

/* Macro per parsare l'header ARP */
#define PARSE_ARP_HDR(_mem_start, _mem_end, _arp_offset, _arp_ptr) ({                         \
    _Static_assert(sizeof(*(_mem_start)) == 1, "_mem_start deve essere un puntatore a byte");    \
    _Static_assert(sizeof(*(_mem_end)) == 1, "_mem_end deve essere un puntatore a byte");        \
    _Static_assert(__builtin_types_compatible_p(typeof(_arp_ptr), struct arphdr *),              \
                   "_arp_ptr deve essere di tipo struct arphdr *");                           \
    _Static_assert(__builtin_types_compatible_p(typeof(_arp_offset), int) ||                     \
                   __builtin_types_compatible_p(typeof(_arp_offset), size_t),                     \
                   "_arp_offset deve essere di tipo int o size_t");                           \
    size_t _arp_hdr_len = 0;                                                                     \
    unsigned char *__hdr_ptr = (unsigned char *)(_mem_start) + _arp_offset;                      \
    if (MEM_ACCESS_OK(__hdr_ptr, sizeof(struct arphdr), _mem_start, _mem_end)) {                 \
         _arp_ptr = (struct arphdr *)__hdr_ptr;                                                 \
         _arp_hdr_len = sizeof(struct arphdr);                                                  \
    }                                                                                          \
    sizeof(struct arphdr);                                                                     \
})

/* Macro per parsare l'header ICMP */
#define PARSE_ICMP_HDR(_mem_start, _mem_end, _icmp_offset, _icmp_ptr) ({                        \
    _Static_assert(sizeof(*(_mem_start)) == 1, "_mem_start deve essere un puntatore a byte");     \
    _Static_assert(sizeof(*(_mem_end)) == 1, "_mem_end deve essere un puntatore a byte");         \
    _Static_assert(__builtin_types_compatible_p(typeof(_icmp_ptr), struct icmphdr *),             \
                   "_icmp_ptr deve essere di tipo struct icmphdr *");                           \
    _Static_assert(__builtin_types_compatible_p(typeof(_icmp_offset), int) ||                     \
                   __builtin_types_compatible_p(typeof(_icmp_offset), size_t),                     \
                   "_icmp_offset deve essere di tipo int o size_t");                             \
    size_t _icmp_hdr_len = 0;                                                                    \
    unsigned char *__hdr_ptr = (unsigned char *)(_mem_start) + _icmp_offset;                     \
    if (MEM_ACCESS_OK(__hdr_ptr, sizeof(struct icmphdr), _mem_start, _mem_end)) {                \
         _icmp_ptr = (struct icmphdr *)__hdr_ptr;                                               \
         _icmp_hdr_len = sizeof(struct icmphdr);                                                \
    }                                                                                          \
    _icmp_hdr_len;                                                                             \
})


#endif