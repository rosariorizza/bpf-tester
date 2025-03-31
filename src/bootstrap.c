// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
#include <argp.h>
#include <arpa/inet.h>
#include <assert.h>
#include <bpf/libbpf.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include "bootstrap.h"
#include "bootstrap.skel.h"
#include "const.h"

/* Nuova struttura per memorizzare i flag degli header parsati */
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
static struct env {
	bool verbose;
	long min_duration_ms;
} env;

const char *argp_program_version = "bootstrap 0.0";
const char *argp_program_bug_address = "<bpf@vger.kernel.org>";
const char argp_program_doc[] =
	"BPF XDP program that prints header parsing info for each flow.\n"
	"\n"
	"USAGE: ./bootstrap [-d <min-duration-ms>] [-v] <interface-name>\n";

static const struct argp_option opts[] = {
	{"verbose", 'v', NULL, 0, "Verbose debug output"},
	{"duration", 'd', "DURATION-MS", 0, "Minimum process duration (ms) to report"},
	{},
};

struct arguments {
	char *interface_name;
};

static error_t parse_arg(int key, char *arg, struct argp_state *state)
{
	struct arguments *arguments = state->input;
	switch (key) {
	case 'v':
		env.verbose = true;
		break;
	case 'd':
		errno = 0;
		env.min_duration_ms = strtol(arg, NULL, 10);
		if (errno || env.min_duration_ms <= 0) {
			fprintf(stderr, "Invalid duration: %s\n", arg);
			argp_usage(state);
		}
		break;
	case ARGP_KEY_ARG:
		if (state->arg_num >= 1) {
			argp_usage(state);
		}
		arguments->interface_name = arg;
		break;
	case ARGP_KEY_END:
		if (state->arg_num < 1) {
			fprintf(stderr, "Interface name not provided\n");
			argp_usage(state);
		}
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static const struct argp argp = {
	.options = opts,
	.parser = parse_arg,
	.doc = argp_program_doc,
};

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG && !env.verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static volatile bool exiting = false;

static void sig_handler(int sig)
{
	exiting = true;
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
	struct bootstrap_bpf *skel;
	struct arguments args;
	int err;

	/* Parse command line arguments */
	err = argp_parse(&argp, argc, argv, 0, NULL, &args);
	if (err)
		return err;

	unsigned int interface_index = if_nametoindex(args.interface_name);
	if (interface_index == 0) {
		printf("Invalid interface name '%s'\n", args.interface_name);
		return 1;
	}

	printf("Listening on interface '%s' (index %d)...\n\n", args.interface_name, interface_index);

	/* Set up libbpf errors and debug info callback */
	libbpf_set_print(libbpf_print_fn);

	char log_buf[64 * 1024];
	LIBBPF_OPTS(bpf_object_open_opts, opts,
		.kernel_log_buf = log_buf,
		.kernel_log_size = sizeof(log_buf),
		.kernel_log_level = 4,
	);


	/* Cleaner handling of Ctrl-C */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	/* Load and verify BPF application */
	skel = bootstrap_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF skeleton\n");
		return 1;
	}

	/* Load & verify BPF programs */
	err = bootstrap_bpf__load(skel);
	// Print the verifier log
	for (int i=0; i < sizeof(log_buf); i++) {
		if (log_buf[i] == 0 && log_buf[i+1] == 0) {
			break;
		}
		printf("%c", log_buf[i]);
	}
	if (err) {
		printf("Failed to load BPF object\n");
		bootstrap_bpf__destroy(skel);
		return 1;
	}
	// if (err) {
	// 	fprintf(stderr, "Failed to load and verify BPF skeleton\n");
	// 	goto cleanup;
	// }

	/* Attach XDP program to interface */
	skel->links.xdp_parser_func = bpf_program__attach_xdp(skel->progs.xdp_parser_func, interface_index);

	/* Attach BPF programs */
	err = bootstrap_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton\n");
		goto cleanup;
	}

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

cleanup:
	/* Clean up */
	ring_buffer__free(rb);
	bootstrap_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
