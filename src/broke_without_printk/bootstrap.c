// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2020 Facebook */

#include <argp.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "bootstrap.skel.h" // Skeleton generato dal programma kernel

/* Struttura per configurare il comportamento (eventuali flag di debug) */
static struct env {
	bool verbose;
} env;

const char *argp_program_version = "bootstrap 0.0";
const char *argp_program_bug_address = "<bpf@vger.kernel.org>";
const char argp_program_doc[] =
	"Programma loader che carica il programma kernel XDP senza produrre output.\n"
	"\n"
	"USAGE: ./bootstrap [-v] <interface-name>\n";

static const struct argp_option opts[] = {
	{"verbose", 'v', NULL, 0, "Abilita output di debug"},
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
	case ARGP_KEY_ARG:
		if (state->arg_num >= 1)
			argp_usage(state);
		arguments->interface_name = arg;
		break;
	case ARGP_KEY_END:
		if (state->arg_num < 1) {
			fprintf(stderr, "Nome dell'interfaccia non specificato\n");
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

/* Funzione di callback per la stampa degli errori di libbpf */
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

int main(int argc, char **argv)
{
	struct bootstrap_bpf *skel;
	struct arguments args;
	int err;

	/* Parsing degli argomenti */
	err = argp_parse(&argp, argc, argv, 0, NULL, &args);
	if (err)
		return err;

	unsigned int ifindex = if_nametoindex(args.interface_name);
	if (ifindex == 0) {
		fprintf(stderr, "Interfaccia '%s' non valida\n", args.interface_name);
		return 1;
	}

	/* Configura la callback per il debug di libbpf */
	libbpf_set_print(libbpf_print_fn);

	/* Gestione dei segnali per una terminazione pulita */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	/* Carica e verifica lo skeleton del programma BPF */
	skel = bootstrap_bpf__open();
	if (!skel) {
		fprintf(stderr, "Errore nell'apertura dello skeleton BPF\n");
		return 1;
	}
	err = bootstrap_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Errore nel caricamento/verifica dello skeleton BPF\n");
		goto cleanup;
	}


	/* Attacca il programma XDP all'interfaccia specificata */
	skel->links.xdp_parser_func = bpf_program__attach_xdp(skel->progs.xdp_parser_func, ifindex);
	if (!skel->links.xdp_parser_func) {
		fprintf(stderr, "Errore nell'attacco del programma XDP\n");
		goto cleanup;
	}

	/* Il programma kernel è ora caricato ed attaccato.
	   Non viene prodotto output: il loader rimane in esecuzione fino a ricevere SIGINT/SIGTERM. */
	   printf("Attesa di un segnale di terminazione...\n");

	   while (!exiting)
	   	break;
		sleep(1);

cleanup:
	bootstrap_bpf__destroy(skel);
	return err < 0 ? -err : 0;
}
