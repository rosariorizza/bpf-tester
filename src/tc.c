// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2022 Hengqi Chen */
#include <signal.h>
#include <unistd.h>
#include "tc.skel.h"

#define LO_IFINDEX 1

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



static volatile sig_atomic_t exiting = 0;

static void sig_int(int signo)
{
	exiting = 1;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	return vfprintf(stderr, format, args);
}

/* Funzione di callback per il ring buffer: stampa i flag della nuova struttura */
static int handle_event(void *ctx, void *data, size_t data_sz)
{
	struct header_info *info = data;
	__u32 addr = info->saddr;
	//if(!info->icmp) return 0;
    //if(info->src_port != 512) return 0;


	printf("Parsed Headers:\n");
	printf("  Ethernet: %s\n", info->eth ? "Yes" : "No");
	printf("  IPv4:     %s\n", info->ip ? "Yes" : "No");
	printf("  TCP:      %s\n", info->tcp ? "Yes" : "No");
	printf("  UDP:      %s\n", info->udp ? "Yes" : "No");
	printf("  ARP:      %s\n", info->arp ? "Yes" : "No");
	printf("  ICMP:     %s\n", info->icmp ? "Yes" : "No");
	printf("  IPVERSION:     %d\n", info->version);
	printf("  PORT IN:     %d\n", info->src_port);
	printf("  PORT OUT:     %d\n", info->dst_port);
	printf("  %u.%u.%u.%u  \n\n", (addr >> 24) & 0xFF, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, (addr & 0xFF));

	return 0;
}


int main(int argc, char **argv)
{
    struct ring_buffer *rb = NULL;
	DECLARE_LIBBPF_OPTS(bpf_tc_hook, tc_hook, .ifindex = LO_IFINDEX,
			    .attach_point = BPF_TC_INGRESS);
	DECLARE_LIBBPF_OPTS(bpf_tc_opts, tc_opts, .handle = 1, .priority = 1);
	bool hook_created = false;
	struct tc_bpf *skel;
	int err;

	libbpf_set_print(libbpf_print_fn);

	skel = tc_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	/* The hook (i.e. qdisc) may already exists because:
	 *   1. it is created by other processes or users
	 *   2. or since we are attaching to the TC ingress ONLY,
	 *      bpf_tc_hook_destroy does NOT really remove the qdisc,
	 *      there may be an egress filter on the qdisc
	 */
	err = bpf_tc_hook_create(&tc_hook);
	if (!err)
		hook_created = true;
	if (err && err != -EEXIST) {
		fprintf(stderr, "Failed to create TC hook: %d\n", err);
		goto cleanup;
	}

	tc_opts.prog_fd = bpf_program__fd(skel->progs.tc_ingress);
	err = bpf_tc_attach(&tc_hook, &tc_opts);
	if (err) {
		fprintf(stderr, "Failed to attach TC: %d\n", err);
		goto cleanup;
	}

	if (signal(SIGINT, sig_int) == SIG_ERR) {
		err = errno;
		fprintf(stderr, "Can't set signal handler: %s\n", strerror(errno));
		goto cleanup;
	}

	printf("Successfully started! Please run `sudo cat /sys/kernel/debug/tracing/trace_pipe` "
	       "to see output of the BPF program.\n");

	/* Set up ring buffer polling (la mappa "rb" contiene gli eventi di tipo header_info) */
	rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
	if (!rb) {
		err = -1;
		fprintf(stderr, "Failed to create ring buffer\n");
		goto cleanup;
	}

	while (!exiting) {
		err = ring_buffer__poll(rb, 100 /* timeout, ms */);
		/* Ctrl-C causerà -EINTR */
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			printf("Error polling ring buffer: %d\n", err);
			break;
		}
	}

	tc_opts.flags = tc_opts.prog_fd = tc_opts.prog_id = 0;
	err = bpf_tc_detach(&tc_hook, &tc_opts);
	if (err) {
		fprintf(stderr, "Failed to detach TC: %d\n", err);
		goto cleanup;
	}

cleanup:
	if (hook_created)
		bpf_tc_hook_destroy(&tc_hook);
    ring_buffer__free(rb);
	tc_bpf__destroy(skel);
	return -err;
}
