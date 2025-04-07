

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "bootstrap.h"
#include "flags.h"
#include "const.h"
#include "errno.h"
#include "macros.h"


/* Mappa ring buffer */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} rb SEC(".maps");

/* Struttura per memorizzare quali header sono stati trovati */
struct header_info {
    __u8 eth;
    __u8 ip;
    __u8 tcp;
    __u8 udp;
    __u8 arp;
    __u8 icmp;
    __be32 saddr;
    __be16 src_port;
    __be16 dst_port;
    __u8 version;
};


SEC("xdp")
int xdp_parser_func(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    unsigned char *mem_start = data;
    unsigned char *mem_end = data_end;

    /* Inizializza la struttura di output */
    struct header_info info = {0};

    /* Puntatori per gli header */
    struct ethhdr *eth = NULL;
    struct iphdr  *iph = NULL;
    struct tcphdr *tcph = NULL;
    struct udphdr *udph = NULL;
    struct arphdr *arph = NULL;
    struct icmphdr *icmph = NULL;

    /* Parsing header Ethernet partendo dall'offset 0 */
    size_t eth_hdr_len = PARSE_ETH_HDR(mem_start, mem_end, 0, eth);
    if (eth_hdr_len == 0)
        goto out;
    
    info.eth = 1;

    /* Verifica il tipo di protocollo dell'header Ethernet */
    if (bpf_ntohs(eth->h_proto) == ETH_P_IPV4) {
        /* Parsing header IPv4 */
        size_t ip_hdr_len = PARSE_IPV4_HDR(mem_start, mem_end, eth_hdr_len, iph);
        if (ip_hdr_len == 0)
            goto out;
        info.ip = 1;
        info.version = iph->version;
        info.saddr = bpf_ntohl(iph->saddr);
            
        /* Controlla il protocollo IP */
        if (iph->protocol == IPPROTO_TCP) {
            size_t tcp_hdr_len = PARSE_TCP_HDR(mem_start, mem_end, eth_hdr_len + ip_hdr_len, tcph);
            if (tcp_hdr_len == 0) goto out;
            info.tcp = 1;

            info.src_port = bpf_ntohs(tcph->source);
            info.dst_port = bpf_ntohs(tcph->dest);
        

        } else if (iph->protocol == IPPROTO_UDP) {
            size_t udp_hdr_len = PARSE_UDP_HDR(mem_start, mem_end, eth_hdr_len + ip_hdr_len, udph);
            if (udp_hdr_len == 0) goto out;
                info.udp = 1;
        } else if (iph->protocol == IPPROTO_ICMP) {
            size_t icmp_hdr_len = PARSE_ICMP_HDR(mem_start, mem_end, eth_hdr_len + ip_hdr_len, icmph);
            if (icmp_hdr_len == 0) goto out;
                info.icmp = 1;
        }

    } else if (bpf_ntohs(eth->h_proto) == ETH_P_ARP) {
        /* Parsing header ARP */
        size_t arp_hdr_len = PARSE_ARP_HDR(mem_start, mem_end, eth_hdr_len, arph);
        if (arp_hdr_len == 0) goto out;
            info.arp = 1;
    }

out:
	{
    	/* Inserisce la struttura con i flag degli header nel ring buffer */
    	struct header_info *rb_info = bpf_ringbuf_reserve(&rb, sizeof(struct header_info), 0);
    	if (rb_info) {
    	    *rb_info = info;
    	    bpf_ringbuf_submit(rb_info, 0);
    	}
	}
    return XDP_PASS;
}

char __license[] SEC("license") = "GPL";
