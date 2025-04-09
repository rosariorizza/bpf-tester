#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

int c = 0;
char message[12] = "Hello World";

struct data_t
{
   int pid;
   int uid;
   int counter;
   char command[16];
   char message[12];
};

struct msg_t
{
   char message[12];
};

struct
{
   __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
   __uint(key_size, sizeof(u32));
   __uint(value_size, sizeof(u32));
} output SEC(".maps");

struct
{
   __uint(type, BPF_MAP_TYPE_HASH);
   __uint(max_entries, 10240);
   __type(key, u32);
   __type(value, int);
} my_map SEC(".maps");


SEC("ksyscall/execve")
int kprobe_exec(void *ctx)
{
   c++;
   int key = 1;

   volatile void *value = bpf_map_lookup_elem(&my_map, &key);

   if (value != NULL)
   {
      if (c < sizeof(message))
      {
         //volatile void *value2 = bpf_map_lookup_elem(&my_map, &key); // crea lo stesso problema
         char a = message[c];
         bpf_printk("%c", a);

      }
   }
   else
   {
      if (c < sizeof(message))
      {
         //bpf_printk("AAAAA"); // se viene lasciata, annulla i controlli effettuati sui registri, richiedendo un nuovo controllo prima del prossimo accesso
         //if (c < sizeof(message)){  //fix del problema
            char a = *(message+c);
            bpf_printk("%c", a);
         //}

      };
   }

   return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
