/* Turns packet recordings into training rows, using the same flow.h as the kernel program.
 *
 *   extract in.pcap out.bin          one row per flow checkpoint
 *   (as a shared library)            forest_score() scores rows with the same tree walk as the kernel
 *
 * Reads the pcap format and the newer pcapng format, with Ethernet frames.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "flow.h"

struct row {
    __u64 first_ns;                    /* recording time, for labels */
    __u32 src, dst;
    __u16 sport, dport;
    __u32 flow_id;
    __u32 x[N_FEATURES];
    __s16 seq_len[SEQ_LEN];
    __u32 seq_gap[SEQ_LEN];
};

/* ---- a plain hash table: slots are searched one after another from the hashed position ---- */
#define FLOW_SLOTS (1u << 22)
#define HOST_SLOTS (1u << 20)
struct flow_slot { int used; __u32 id; struct flow_key k; struct flow f; };
struct host_slot { int used; __u32 ip; struct host h; };
static struct flow_slot *ftab;
static struct host_slot *htab;

static __u32 hash(const void *p, size_t n)
{
    __u32 h = 2166136261u;
    for (size_t i = 0; i < n; i++)
        h = (h ^ ((const __u8 *)p)[i]) * 16777619u;
    return h ^ (h >> 15);
}
static struct flow_slot *flow_find(const struct flow_key *k)
{
    __u32 i = hash(k, sizeof(*k));
    for (;; i++) {
        struct flow_slot *s = &ftab[i & (FLOW_SLOTS - 1)];
        if (!s->used || !memcmp(&s->k, k, sizeof(*k)))
            return s;
    }
}
static struct host *host_find(__u32 ip, __u64 now)
{
    __u32 i = hash(&ip, 4);
    for (;; i++) {
        struct host_slot *s = &htab[i & (HOST_SLOTS - 1)];
        if (!s->used) {
            s->used = 1;
            s->ip = ip;
        }
        if (s->ip == ip) {
            host_roll(&s->h, now);
            return &s->h;
        }
    }
}

static int parse(const __u8 *d, __u32 cap, struct pkt *p)
{
    memset(p, 0, sizeof(*p));
    if (cap < 34 || d[12] != 8 || d[13] != 0)
        return 0;
    const __u8 *ip = d + 14;
    __u32 ihl = (ip[0] & 15) * 4, proto = ip[9], head = ihl;
    if (ihl < 20 || (((ip[6] & 0x1f) << 8) | ip[7]))
        return 0;
    const __u8 *l4 = ip + ihl;
    __u32 left = cap - 14 > ihl ? cap - 14 - ihl : 0;
    memcpy(&p->src, ip + 12, 4);
    memcpy(&p->dst, ip + 16, 4);
    __u32 len = ip[2] << 8 | ip[3];
    if (proto == 6) {
        if (left < 20)
            return 0;
        p->flags = l4[13];
        head += (l4[12] >> 4) * 4;
    } else if (proto == 17) {
        if (left < 8)
            return 0;
        head += 8;
    } else {
        return 0;
    }
    if (!len)                          /* large sends recorded before the card split them */
        len = cap - 14;
    p->sport = l4[0] << 8 | l4[1];
    p->dport = l4[2] << 8 | l4[3];
    p->payload = len > head ? len - head : 0;
    p->key.proto = proto;
    int src_first = p->src < p->dst || (p->src == p->dst && p->sport < p->dport);
    p->key.ip_a = src_first ? p->src : p->dst;
    p->key.ip_b = src_first ? p->dst : p->src;
    p->key.port_a = src_first ? p->sport : p->dport;
    p->key.port_b = src_first ? p->dport : p->sport;
    return 1;
}

static __u32 next_id;
static __u64 n_packets, n_rows;

static void packet(const __u8 *d, __u32 cap, __u64 now, FILE *out)
{
    struct pkt p;
    if (!parse(d, cap, &p))
        return;
    n_packets++;
    struct flow_slot *s = flow_find(&p.key);
    int fresh = !s->used || (now > s->f.last_ns && now - s->f.last_ns > IDLE_NS);
    if (fresh) {
        if (next_id > FLOW_SLOTS / 2) {
            fprintf(stderr, "too many flows\n");
            exit(1);
        }
        memset(s, 0, sizeof(*s));
        s->used = 1;
        s->id = next_id++;
        s->k = p.key;
        flow_start(&s->f, &p, now);
    }
    __u32 target = s->f.src == p.src ? p.dst : p.src;
    struct host *src = host_find(s->f.src, now);
    host_add(src, &s->f, &p, fresh, flow_add(&s->f, &p, now));
    if (!is_checkpoint(s->f.fwd + s->f.bwd))
        return;
    struct row r = {.first_ns = s->f.first_ns, .src = s->f.src, .dst = target,
                    .sport = s->f.sport, .dport = s->f.dport, .flow_id = s->id};
    features(r.x, &s->f, src);
    r.x[F_PROTO] = p.key.proto;
    memcpy(r.seq_len, s->f.seq_len, sizeof(r.seq_len));
    memcpy(r.seq_gap, s->f.seq_gap, sizeof(r.seq_gap));
    fwrite(&r, sizeof(r), 1, out);
    n_rows++;
}

static __u8 buf[1 << 20];

static void read_pcap(FILE *in, FILE *out, __u32 magic)
{
    __u32 h[5], rec[4];
    __u64 unit = magic == 0xa1b23c4d ? 1 : 1000;     /* nanosecond or microsecond stamps */
    if (fread(h, 4, 5, in) != 5)
        return;
    while (fread(rec, 4, 4, in) == 4) {
        if (rec[2] > sizeof(buf) || fread(buf, 1, rec[2], in) != rec[2])
            break;
        packet(buf, rec[2], rec[0] * 1000000000ULL + rec[1] * unit, out);
    }
}

static void read_pcapng(FILE *in, FILE *out)
{
    __u32 head[2];
    __u64 unit[64];                    /* nanoseconds per clock tick of each interface */
    int n_if = 0;
    rewind(in);
    while (fread(head, 4, 2, in) == 2) {
        __u32 len = head[1];
        if (len < 12 || len - 8 > sizeof(buf) || fread(buf, 1, len - 8, in) != len - 8)
            break;
        if (head[0] == 1 && n_if < 64) {             /* interface description */
            unit[n_if] = 1000;
            for (__u32 o = 8; o + 4 <= len - 12;) {
                __u16 code = *(__u16 *)(buf + o), ol = *(__u16 *)(buf + o + 2);
                if (!code)
                    break;
                if (code == 9)
                    unit[n_if] = buf[o + 4] == 9 ? 1 : buf[o + 4] == 7 ? 100 : 1000;
                o += 4 + ((ol + 3) & ~3u);
            }
            n_if++;
        } else if (head[0] == 6) {                   /* one packet */
            __u32 *w = (__u32 *)buf;
            __u64 t = ((__u64)w[1] << 32 | w[2]) * unit[w[0] < 64 ? w[0] : 0];
            if (w[3] <= len - 32)
                packet(buf + 20, w[3], t, out);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: extract in.pcap out.bin\n");
        return 1;
    }
    FILE *in = fopen(argv[1], "rb"), *out = fopen(argv[2], "wb");
    ftab = calloc(FLOW_SLOTS, sizeof(*ftab));
    htab = calloc(HOST_SLOTS, sizeof(*htab));
    __u32 magic = 0;
    if (!in || !out || !ftab || !htab || fread(&magic, 4, 1, in) != 1) {
        perror("extract");
        return 1;
    }
    setvbuf(in, 0, _IOFBF, 1 << 22);
    if (magic == 0x0a0d0d0a)
        read_pcapng(in, out);
    else if (magic == 0xa1b2c3d4 || magic == 0xa1b23c4d)
        read_pcap(in, out, magic);
    else {
        fprintf(stderr, "not a pcap file\n");
        return 1;
    }
    fclose(out);
    printf("%llu packets, %u flows, %llu rows\n", (unsigned long long)n_packets, next_id,
           (unsigned long long)n_rows);
    return 0;
}

/* Scores n rows with a forest, by the same walk as the kernel's walk(). */
void forest_score(const struct node *nodes, __u32 trees, const __u32 *x, __u64 n, __u32 *score)
{
    for (__u64 r = 0; r < n; r++) {
        const __u32 *row = x + r * N_FEATURES;
        __u32 sum = 0;
        for (__u32 t = 0; t < trees; t++) {
            const struct node *base = nodes + t * TREE_NODES;
            __u32 at = 0;
            while (base[at].feature != LEAF)
                at = row[base[at].feature] <= base[at].threshold ? base[at].left : base[at].right;
            sum += base[at].score;
        }
        score[r] = sum / trees;
    }
}

/* Where Python finds things inside struct flow. */
__u32 flow_size(void) { return sizeof(struct flow); }
__u32 flow_blocked_at(void) { return __builtin_offsetof(struct flow, blocked); }
