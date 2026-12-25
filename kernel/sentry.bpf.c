/* The fast path: classifies flows inside the kernel, before Linux spends time on the packets. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "flow.h"

enum { MODE_OBSERVE = 0, MODE_ENFORCE = 1 };
enum { EV_UNSURE = 0, EV_BLOCKED = 1, EV_SAMPLE = 2 };

/* Written by the controller, read by the kernel program for every packet. */
struct config {
    __u32 mode;
    __u32 bank;            /* which half of the node array holds the live model */
    __u32 trees;           /* 0 means that no model is loaded */
    __u32 block_at;        /* score at or above this blocks the flow */
    __u32 ask_at;          /* score from here up to block_at: the larger model is asked */
    __u32 sample_every;    /* send 1 in this many flows at packet 8 for drift checks, 0 for none */
    __u32 ask_once;        /* 1 only in an experiment: the first question about a flow is the last */
    __u32 unused;
    __u64 test_clock;      /* used by the tests instead of the real time, 0 normally */
};

/* Sent to the controller. */
struct event {
    struct flow_key key;
    __u32 src, dst;
    __u32 kind, score;
    __u32 x[N_FEATURES];
    __s16 seq_len[SEQ_LEN];
    __u32 seq_gap[SEQ_LEN];
};

enum { C_PACKETS, C_DROPPED, C_BLOCKED, C_UNSURE, C_SRC_DROPPED, C_LOST_EVENTS, N_COUNTERS };

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct config); } config SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2 * BANK_NODES);
         __type(key, __u32); __type(value, struct node); } nodes SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536);
         __type(key, struct flow_key); __type(value, struct flow); } flows SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536);
         __type(key, __u32); __type(value, struct host); } hosts SEC(".maps");
/* Flows that the larger model wants blocked, written by the controller. */
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536);
         __type(key, struct flow_key); __type(value, __u32); } condemned SEC(".maps");
/* Addresses that are blocked completely, with the time at which the block ends. */
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384);
         __type(key, __u32); __type(value, __u64); } blocked_sources SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 22); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, N_COUNTERS);
         __type(key, __u32); __type(value, __u64); } counters SEC(".maps");
/* Scratch memory, because an eBPF program has only 512 bytes of stack. */
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct flow); } blank_flow SEC(".maps");
/* The features and score of the last classified flow on each CPU, read by the tests. */
struct scratch { __u32 x[FEATURE_SLOTS]; __u32 score, classified; };
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct scratch); } scratch SEC(".maps");

INLINE void count(__u32 which)
{
    __u64 *c = bpf_map_lookup_elem(&counters, &which);
    if (c)
        (*c)++;
}

INLINE int parse(struct xdp_md *ctx, struct pkt *p)
{
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
        return 0;
    if (ip->ihl < 5 || (ip->frag_off & bpf_htons(0x1fff)))   /* not the first fragment */
        return 0;
    void *l4 = (void *)ip + ip->ihl * 4;
    __u32 head = ip->ihl * 4, len = bpf_ntohs(ip->tot_len);

    p->src = ip->saddr;
    p->dst = ip->daddr;
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *t = l4;
        if ((void *)(t + 1) > end)
            return 0;
        p->sport = bpf_ntohs(t->source);
        p->dport = bpf_ntohs(t->dest);
        p->flags = ((__u8 *)t)[13];
        head += t->doff * 4;
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *u = l4;
        if ((void *)(u + 1) > end)
            return 0;
        p->sport = bpf_ntohs(u->source);
        p->dport = bpf_ntohs(u->dest);
        head += 8;
    } else {
        return 0;
    }
    p->payload = len > head ? len - head : 0;
    p->key.proto = ip->protocol;
    int src_first = p->src < p->dst || (p->src == p->dst && p->sport < p->dport);
    p->key.ip_a = src_first ? p->src : p->dst;
    p->key.ip_b = src_first ? p->dst : p->src;
    p->key.port_a = src_first ? p->sport : p->dport;
    p->key.port_b = src_first ? p->dport : p->sport;
    return 1;
}

INLINE struct host *host_get(__u32 ip, __u64 now)
{
    struct host *h = bpf_map_lookup_elem(&hosts, &ip);
    if (!h) {
        struct host fresh = {};
        bpf_map_update_elem(&hosts, &ip, &fresh, BPF_NOEXIST);
        h = bpf_map_lookup_elem(&hosts, &ip);
        if (!h)
            return 0;
    }
    host_roll(h, now);
    return h;
}

/* Walks one tree from its root to a leaf and returns the leaf's score. */
static __attribute__((noinline)) __u32 walk(__u32 base, struct scratch *s)
{
    __u32 at = 0;
    if (!s)
        return 0;
    for (int depth = 0; depth <= MAX_DEPTH; depth++) {
        __u32 i = base + (at & (TREE_NODES - 1));
        struct node *n = bpf_map_lookup_elem(&nodes, &i);
        if (!n)
            return 0;
        if (n->feature == LEAF)
            return n->score;
        at = s->x[n->feature & (FEATURE_SLOTS - 1)] <= n->threshold ? n->left : n->right;
    }
    return 0;
}

INLINE void send_event(struct flow *f, struct pkt *p, struct scratch *s, __u32 kind)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        count(C_LOST_EVENTS);
        return;
    }
    e->key = p->key;
    e->src = f->src;
    e->dst = f->src == p->src ? p->dst : p->src;
    e->kind = kind;
    e->score = s->score;
    __builtin_memcpy(e->x, s->x, sizeof(e->x));
    __builtin_memcpy(e->seq_len, f->seq_len, sizeof(e->seq_len));
    __builtin_memcpy(e->seq_gap, f->seq_gap, sizeof(e->seq_gap));
    bpf_ringbuf_submit(e, 0);
}

/* Runs the forest on the features in s and acts on the score. Only a block is final. A flow that
 * looks harmless now is judged again at its next checkpoint. */
INLINE void classify(struct config *c, struct flow *f, struct pkt *p, struct scratch *s, __u32 n)
{
    __u32 bank = (c->bank & 1) * BANK_NODES, sum = 0, trees = c->trees;

    for (__u32 t = 0; t < MAX_TREES; t++) {
        if (t >= trees)
            break;
        sum += walk(bank + t * TREE_NODES, s);
    }
    if (!trees)
        return;
    s->score = sum / trees;
    s->classified++;
    if (s->score >= c->block_at) {
        f->blocked = 1;
        count(C_BLOCKED);
        send_event(f, p, s, EV_BLOCKED);
    } else if (s->score >= c->ask_at && n >= 4) {
        f->asked = 1;
        count(C_UNSURE);
        send_event(f, p, s, EV_UNSURE);
    }
}

INLINE __u16 fold(__u32 sum)
{
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

/* Turns the attacker's packet into a TCP reset and lets it travel on to the server.
 *
 * Dropping the packets of an open connection is not enough. The server never hears that the
 * connection is over, and keeps one of its limited places reserved for it. The reset uses the
 * sequence number of the packet it replaces, which is the one that the server expects next. */
INLINE int close_at_server(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct iphdr *ip = (void *)(eth + 1);
    struct tcphdr *t = (void *)(ip + 1);
    __u32 size = sizeof(*eth) + sizeof(*ip) + sizeof(*t);

    if ((void *)(t + 1) > end || ip->ihl != 5)
        return XDP_DROP;
    int extra = (end - data) - size;
    ip->tot_len = bpf_htons(sizeof(*ip) + sizeof(*t));
    ip->check = 0;
    ip->check = fold(bpf_csum_diff(0, 0, (__be32 *)ip, sizeof(*ip), 0));
    t->ack_seq = 0;
    ((__u8 *)t)[12] = 5 << 4;          /* header length: 5 words, no options */
    ((__u8 *)t)[13] = TH_RST;
    t->window = 0;
    t->urg_ptr = 0;
    t->check = 0;
    /* The TCP checksum also covers the two addresses, the protocol number and the length. */
    __u32 sum = bpf_csum_diff(0, 0, (__be32 *)t, sizeof(*t), bpf_htonl(IPPROTO_TCP << 16 | sizeof(*t)));
    sum = bpf_csum_diff(0, 0, &ip->saddr, 8, sum);
    t->check = fold(sum);
    if (extra > 0 && bpf_xdp_adjust_tail(ctx, -extra))
        return XDP_DROP;
    return XDP_PASS;
}

SEC("xdp")
int sentry(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct config *c = bpf_map_lookup_elem(&config, &zero);
    struct pkt p = {};
    if (!c || !parse(ctx, &p))
        return XDP_PASS;
    count(C_PACKETS);
    __u64 now = c->test_clock ? c->test_clock : bpf_ktime_get_ns();
    int enforce = c->mode == MODE_ENFORCE;

    __u64 *until = bpf_map_lookup_elem(&blocked_sources, &p.src);
    if (until && now < *until && enforce) {
        count(C_SRC_DROPPED);
        return p.key.proto == IPPROTO_TCP && !(p.flags & TH_SYN) ? close_at_server(ctx) : XDP_DROP;
    }

    /* 1. Find the flow, or start a new one. */
    struct flow *f = bpf_map_lookup_elem(&flows, &p.key);
    /* Another CPU may have stored a slightly later time already. Without the first comparison the
     * subtraction would then wrap around to a huge number and the flow would be started again. */
    int fresh = !f || (now > f->last_ns && now - f->last_ns > IDLE_NS);
    if (fresh) {
        struct flow *blank = bpf_map_lookup_elem(&blank_flow, &zero);
        if (!blank)
            return XDP_PASS;
        bpf_map_update_elem(&flows, &p.key, blank, BPF_ANY);
        bpf_map_delete_elem(&condemned, &p.key);
        f = bpf_map_lookup_elem(&flows, &p.key);
        if (!f)
            return XDP_PASS;
        flow_start(f, &p, now);
    }

    /* 2. Update the counters of the flow and of the host that opened it. */
    struct host *src = host_get(f->src, now);
    if (!src)
        return XDP_PASS;
    host_add(src, f, &p, fresh, flow_add(f, &p, now));

    /* 3. Judge the flow if it has just reached a checkpoint. */
    __u32 n = f->fwd + f->bwd;
    int sample = n == 8 && c->sample_every && bpf_get_prandom_u32() % c->sample_every == 0;
    int judge = !f->blocked && is_checkpoint(n) && !(c->ask_once && f->asked);
    if (c->trees && (sample || judge)) {
        struct scratch *s = bpf_map_lookup_elem(&scratch, &zero);
        if (!s)
            return XDP_PASS;
        features(s->x, f, src);
        s->x[F_PROTO] = p.key.proto;
        /* Samples are taken from all flows, also from blocked ones. Otherwise the drift
         * check would compare a one-sided selection of flows with the training traffic. */
        if (sample)
            send_event(f, &p, s, EV_SAMPLE);
        if (judge)
            classify(c, f, &p, s, n);
    }

    /* 4. Block the flow if the larger model has asked for that since the last packet. */
    if (f->asked && !f->blocked && bpf_map_lookup_elem(&condemned, &p.key))
        f->blocked = 1;
    if (f->blocked && enforce) {
        count(C_DROPPED);
        /* A SYN only asks for a connection, so nothing is open at the server yet. Any other packet
         * from the opener belongs to an open connection, also when flowsentry was started after it. */
        if (p.key.proto == IPPROTO_TCP && !(p.flags & TH_SYN) && !f->closed && p.src == f->src && p.sport == f->sport) {
            f->closed = 1;
            return close_at_server(ctx);
        }
        return XDP_DROP;
    }
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
