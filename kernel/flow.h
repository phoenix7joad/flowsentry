/* Flow state, features and the tree walk.
 *
 * This file is compiled twice. clang compiles it into the kernel program (sentry.bpf.c), and gcc
 * compiles it into the offline tool that turns recordings into training data (extract.c). The
 * model is therefore trained on numbers produced by the same code that runs in the kernel.
 */
#ifndef FLOW_H
#define FLOW_H

#include <linux/types.h>

#define INLINE static inline __attribute__((always_inline))

#define SEQ_LEN 16          /* packets whose size and gap are kept for the slow model */
#define IDLE_NS 30000000000ULL     /* a flow silent for 30 s has ended */
#define WINDOW_NS 5000000000ULL    /* per-host counters restart every 5 s */

#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PSH 0x08
#define TH_ACK 0x10

/* The two ends of a flow, smaller address first, so both directions give the same key. */
struct flow_key {
    __u32 ip_a, ip_b;       /* network byte order */
    __u16 port_a, port_b;   /* host byte order */
    __u8 proto, pad[3];
};

struct pkt {
    struct flow_key key;
    __u32 src, dst;         /* network byte order */
    __u16 sport, dport;     /* host byte order */
    __u16 payload;          /* bytes after the TCP or UDP header */
    __u8 flags;             /* TCP flags, 0 for other protocols */
};

/* What is remembered about one flow. */
struct flow {
    __u64 first_ns, last_ns;
    __u32 src;              /* the opener, who sent the first packet */
    __u32 fwd, bwd;         /* packets from the opener, and packets back */
    __u32 fwd_bytes, bwd_bytes;
    __u32 fwd_data;         /* opener's packets that carry payload */
    __u32 min_size, max_size;   /* payload bytes. Header sizes would reveal the sender's OS */
    __u32 min_gap, max_gap; /* microseconds between packets */
    __u16 syn, ack, fin, rst, psh;
    __u16 sport, dport;     /* as sent by the opener */
    __u8 blocked, asked, closed;    /* asked: the larger model was asked. closed: see close_at_server */
    __s16 seq_len[SEQ_LEN]; /* payload + 1, positive from the opener, negative back */
    __u32 seq_gap[SEQ_LEN];
};

/* What is remembered about one address, in the current 5 s window and the one before. */
struct host {
    __u64 window;
    __u32 opened, answered;           /* flows this host opened, and how many got a reply */
    __u32 prev_opened, prev_answered;
    __u32 data, prev_data;            /* packets with payload that it sent in flows it opened */
    __u64 ports, prev_ports;          /* one bit for each group of ports this host contacted */
};

enum feature {
    F_PROTO, F_PKTS, F_FWD, F_BWD, F_FWD_BYTES, F_BWD_BYTES, F_FWD_DATA,
    F_MIN_SIZE, F_MAX_SIZE, F_MIN_GAP, F_MAX_GAP, F_DURATION,
    F_SYN, F_ACK, F_FIN, F_RST, F_PSH,
    F_SRC_OPENED, F_SRC_UNANSWERED, F_SRC_DATA, F_SRC_PORTS,
    N_FEATURES
};

INLINE __u32 min_u32(__u32 a, __u32 b) { return a < b ? a : b; }
INLINE __u32 max_u32(__u32 a, __u32 b) { return a > b ? a : b; }
INLINE __u32 micros(__u64 ns)
{
    __u64 us = ns / 1000;
    return us > 0xffffffffULL ? 0xffffffffU : (__u32)us;
}

/* Moves a host's counters on when a new 5 s window has started. */
INLINE void host_roll(struct host *h, __u64 now)
{
    __u64 w = now / WINDOW_NS;
    if (h->window == w)
        return;
    int next = h->window + 1 == w;     /* 0 if one or more whole windows were silent */
    h->prev_opened = next ? h->opened : 0;
    h->prev_answered = next ? h->answered : 0;
    h->prev_data = next ? h->data : 0;
    h->prev_ports = next ? h->ports : 0;
    h->opened = h->answered = h->data = 0;
    h->ports = 0;
    h->window = w;
}

/* Notes which port a new flow goes to. 65,536 ports share 64 bits, so ports 80 and 16 use the same
 * bit. That is exact enough to tell a scan of hundreds of ports from a user who contacts four. */
INLINE void ports_add(struct host *src, __u16 port)
{
    src->ports |= 1ULL << (port % 64);
}

/* How many bits are on in the current window and the previous one together. */
INLINE __u32 ports_count(const struct host *src)
{
    return __builtin_popcountll(src->ports | src->prev_ports);
}

/* Is this packet, the first one seen of its flow, an answer? That happens when flowsentry is started
 * while connections are open. Without this check the server would be taken for the opener of all of
 * them and could end up blocked itself. SYN with ACK is always an answer. In the middle of a TCP
 * connection, the side with the smaller port number is taken to be the server. */
INLINE int is_answer(const struct pkt *p)
{
    if (p->key.proto != 6)
        return 0;
    if (p->flags & TH_SYN)
        return !!(p->flags & TH_ACK);
    return p->sport < p->dport;
}

INLINE void flow_start(struct flow *f, const struct pkt *p, __u64 now)
{
    int answer = is_answer(p);
    f->first_ns = f->last_ns = now;
    f->src = answer ? p->dst : p->src;
    f->sport = answer ? p->dport : p->sport;
    f->dport = answer ? p->sport : p->dport;
    f->min_size = 0xffff;
    f->min_gap = 0xffffffff;
}

INLINE int from_opener(const struct flow *f, const struct pkt *p)
{
    return p->src == f->src && p->sport == f->sport;
}

/* Adds one packet to its flow. Returns 1 if this is the first reply the opener received. */
INLINE int flow_add(struct flow *f, const struct pkt *p, __u64 now)
{
    __u32 n = f->fwd + f->bwd;
    __u32 gap = n && now > f->last_ns ? micros(now - f->last_ns) : 0;
    int forward = from_opener(f, p);
    int first_reply = 0;

    if (n) {
        f->min_gap = min_u32(f->min_gap, gap);
        f->max_gap = max_u32(f->max_gap, gap);
    }
    if (forward) {
        f->fwd++;
        f->fwd_bytes += p->payload;
        f->fwd_data += p->payload > 0;
    } else {
        first_reply = f->bwd == 0 && !(p->flags & TH_RST);
        f->bwd++;
        f->bwd_bytes += p->payload;
    }
    f->min_size = min_u32(f->min_size, p->payload);
    f->max_size = max_u32(f->max_size, p->payload);
    f->syn += !!(p->flags & TH_SYN);
    f->ack += !!(p->flags & TH_ACK);
    f->fin += !!(p->flags & TH_FIN);
    f->rst += !!(p->flags & TH_RST);
    f->psh += !!(p->flags & TH_PSH);
    if (n < SEQ_LEN) {
        __u32 i = n;
        /* n is below 16 here, so the compiler would remove the mask as useless. The kernel's
         * verifier cannot see that n is small and then refuses the program. The empty asm line
         * hides the value of i from the compiler, so the mask stays. */
        __asm__ volatile("" : "+r"(i));
        i &= SEQ_LEN - 1;
        __s16 len = p->payload > 32766 ? 32767 : p->payload + 1;
        f->seq_len[i] = forward ? len : -len;
        f->seq_gap[i] = gap;
    }
    f->last_ns = now;
    return first_reply;
}

/* Adds one packet to the counters of the host that opened its flow. Packets of one host can arrive on
 * several CPUs at the same moment, and __sync_fetch_and_add makes sure that no addition is lost. */
INLINE void host_add(struct host *src, const struct flow *f, const struct pkt *p, int new_flow, int first_reply)
{
    if (new_flow) {
        __sync_fetch_and_add(&src->opened, 1);
        ports_add(src, p->dport);
    }
    if (first_reply)
        __sync_fetch_and_add(&src->answered, 1);
    if (p->payload && from_opener(f, p))
        __sync_fetch_and_add(&src->data, 1);
}

/* A flow is judged when its packet count is a power of two: 1, 2, 4, 8, 16 and so on. A power of two
 * has a single bit that is on, and subtracting 1 turns that bit off and all lower bits on. A flow of
 * a million packets is judged only 20 times this way, but it is never trusted for good. */
INLINE int is_checkpoint(__u32 n)
{
    return n && !(n & (n - 1));
}

/* src is the host that opened the flow. There is no feature about the host that received it. An
 * earlier version counted the flows arriving at the server, and during an attack that number is as
 * high for an ordinary user's flow as for the attacker's, so users were blocked too. */
INLINE void features(__u32 *x, const struct flow *f, const struct host *src)
{
    __u32 opened = src->opened + src->prev_opened;
    __u32 answered = src->answered + src->prev_answered;

    x[F_PROTO] = 0;                    /* filled in by the caller */
    x[F_PKTS] = f->fwd + f->bwd;
    x[F_FWD] = f->fwd;
    x[F_BWD] = f->bwd;
    x[F_FWD_BYTES] = f->fwd_bytes;
    x[F_BWD_BYTES] = f->bwd_bytes;
    x[F_FWD_DATA] = f->fwd_data;
    x[F_MIN_SIZE] = f->min_size;
    x[F_MAX_SIZE] = f->max_size;
    x[F_MIN_GAP] = f->fwd + f->bwd > 1 ? f->min_gap : 0;
    x[F_MAX_GAP] = f->max_gap;
    x[F_DURATION] = micros(f->last_ns - f->first_ns);
    x[F_SYN] = f->syn;
    x[F_ACK] = f->ack;
    x[F_FIN] = f->fin;
    x[F_RST] = f->rst;
    x[F_PSH] = f->psh;
    x[F_SRC_OPENED] = opened;
    x[F_SRC_UNANSWERED] = opened > answered ? opened - answered : 0;
    x[F_SRC_DATA] = src->data + src->prev_data;
    x[F_SRC_PORTS] = ports_count(src);
}

/* ---- the model: a random forest stored as an array of nodes ---- */
#define MAX_TREES 16
#define MAX_DEPTH 8
#define TREE_NODES 512                 /* a tree of depth 8 has at most 511 nodes */
#define BANK_NODES (MAX_TREES * TREE_NODES)
#define LEAF 0xffff
#define FEATURE_SLOTS 32               /* power of two, so an index can be bounded with a mask */

struct node {
    __u16 feature;                     /* LEAF, or which feature to compare */
    __u16 left, right;                 /* node numbers inside the same tree */
    __u16 score;                       /* leaf only: chance of attack, 0 to 1000 */
    __u32 threshold;                   /* go left if x[feature] <= threshold */
};

#endif
