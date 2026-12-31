/**
 * @file offline_proto_test.c
 * @brief Offline tests for rawsock_proto.h — synthetic packets only.
 *
 * No sockets, no privileges, no files, no timing and no external input: every
 * fixture is a byte array built in memory and handed to the public parsers.
 *
 * Build & run:
 *   cc -std=c99 -Wall -Wextra -o offline_proto_test tests/offline_proto_test.c
 *   ./offline_proto_test
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../rawsock_proto.h"

static int g_failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            g_failures++;                                                    \
        }                                                                    \
    } while (0)

/* ───────────────  Synthetic packet builder  ─────────────── */

#define BUF_CAP 1024u

typedef struct {
    unsigned char b[BUF_CAP];
    size_t        n;
} buf_t;

static void b_init(buf_t *w)
{
    memset(w, 0, sizeof(*w));
}

static void b_bytes(buf_t *w, const void *p, size_t n)
{
    if (n > BUF_CAP || w->n > BUF_CAP - n) {
        fprintf(stderr, "test fixture overflow\n");
        exit(2);
    }
    if (n) memcpy(w->b + w->n, p, n);
    w->n += n;
}

static void b_u8(buf_t *w, unsigned v)
{
    unsigned char t = (unsigned char)(v & 0xFFu);
    b_bytes(w, &t, 1);
}

static void b_u16(buf_t *w, unsigned v)
{
    unsigned char t[2];
    t[0] = (unsigned char)((v >> 8) & 0xFFu);
    t[1] = (unsigned char)(v & 0xFFu);
    b_bytes(w, t, sizeof t);
}

static void b_u32(buf_t *w, uint32_t v)
{
    unsigned char t[4];
    t[0] = (unsigned char)((v >> 24) & 0xFFu);
    t[1] = (unsigned char)((v >> 16) & 0xFFu);
    t[2] = (unsigned char)((v >> 8) & 0xFFu);
    t[3] = (unsigned char)(v & 0xFFu);
    b_bytes(w, t, sizeof t);
}

/** Append `n` filler bytes that no parser is expected to look at. */
static void b_fill(buf_t *w, size_t n)
{
    while (n--) b_u8(w, 0x5Au);
}

/** One label: length byte plus its bytes. */
static void b_label(buf_t *w, const char *s)
{
    size_t n = strlen(s);
    b_u8(w, (unsigned)n);
    b_bytes(w, s, n);
}

/** A full name: one label per dot-separated part, then the root octet. */
static void b_name(buf_t *w, const char *s)
{
    const char *p = s;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t n = dot ? (size_t)(dot - p) : strlen(p);
        b_u8(w, (unsigned)n);
        b_bytes(w, p, n);
        if (!dot) break;
        p = dot + 1;
    }
    b_u8(w, 0u);
}

/** A compression pointer to `target`. */
static void b_ptr(buf_t *w, size_t target)
{
    b_u8(w, 0xC0u | (unsigned)((target >> 8) & 0x3Fu));
    b_u8(w, (unsigned)(target & 0xFFu));
}

/** `count` labels of the given lengths, filled with 'x'. */
static void b_labels(buf_t *w, const unsigned *lens, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        unsigned j;
        b_u8(w, lens[i]);
        for (j = 0; j < lens[i]; j++) b_u8(w, 'x');
    }
    b_u8(w, 0u);
}

static void b_mac(buf_t *w, const unsigned char *m)
{
    b_bytes(w, m, 6);
}

static void b_ip4(buf_t *w, unsigned a, unsigned b, unsigned c, unsigned d)
{
    b_u8(w, a);
    b_u8(w, b);
    b_u8(w, c);
    b_u8(w, d);
}

/** 1 when `p` still holds the 0xA5 pattern the caller wrote into it. */
static int untouched(const void *p, size_t n)
{
    unsigned char t[1024];
    if (n > sizeof t) return 0;
    memset(t, 0xA5, n);
    return memcmp(p, t, n) == 0;
}

/* ───────────────  Fixtures  ─────────────── */

static void build_arp_request(buf_t *w)
{
    static const unsigned char sha[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    static const unsigned char tha[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    b_init(w);
    b_u16(w, RAWSOCK_PROTO_ARP_HTYPE_ETHERNET);
    b_u16(w, RAWSOCK_PROTO_ARP_PTYPE_IPV4);
    b_u8(w, RAWSOCK_PROTO_ARP_HLEN);
    b_u8(w, RAWSOCK_PROTO_ARP_PLEN);
    b_u16(w, RAWSOCK_PROTO_ARP_OPER_REQUEST);
    b_mac(w, sha);
    b_ip4(w, 192, 168, 1, 10);
    b_mac(w, tha);
    b_ip4(w, 192, 168, 1, 1);
}

static void build_arp_reply(buf_t *w)
{
    static const unsigned char sha[6] = {0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    static const unsigned char tha[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};

    b_init(w);
    b_u16(w, RAWSOCK_PROTO_ARP_HTYPE_ETHERNET);
    b_u16(w, RAWSOCK_PROTO_ARP_PTYPE_IPV4);
    b_u8(w, RAWSOCK_PROTO_ARP_HLEN);
    b_u8(w, RAWSOCK_PROTO_ARP_PLEN);
    b_u16(w, RAWSOCK_PROTO_ARP_OPER_REPLY);
    b_mac(w, sha);
    b_ip4(w, 192, 168, 1, 1);
    b_mac(w, tha);
    b_ip4(w, 192, 168, 1, 10);
}

static void build_icmp6(buf_t *w, unsigned type, unsigned code, unsigned check,
                        uint32_t body)
{
    b_init(w);
    b_u8(w, type);
    b_u8(w, code);
    b_u16(w, check);
    b_u32(w, body);
}

static void build_igmp(buf_t *w, unsigned type, unsigned code, unsigned check,
                       unsigned g0, unsigned g1, unsigned g2, unsigned g3)
{
    b_init(w);
    b_u8(w, type);
    b_u8(w, code);
    b_u16(w, check);
    b_ip4(w, g0, g1, g2, g3);
}

/**
 * IGMPv3 query: 12-byte header declaring `nsrc` sources, of which
 * `sources_written` are actually appended (they may differ on purpose).
 */
static void build_igmp3_query(buf_t *w, unsigned s_qrv, unsigned qqic,
                              unsigned nsrc, unsigned sources_written)
{
    unsigned i;

    b_init(w);
    b_u8(w, RAWSOCK_PROTO_IGMP_TYPE_QUERY);
    b_u8(w, 0u);
    b_u16(w, 0x0EEBu);
    b_ip4(w, 224, 0, 0, 1);
    b_u8(w, s_qrv);
    b_u8(w, qqic);
    b_u16(w, nsrc);
    for (i = 0; i < sources_written; i++) b_ip4(w, 10, 0, 0, i + 1u);
}

/**
 * One question plus one record in each of the answer, authority and additional
 * sections. The answer and additional names are compression pointers back to
 * the question name; the authority name is written out in full.
 */
static void build_dns_full(buf_t *w, size_t *qname_off, size_t *an_rdata,
                           size_t *ns_rdata, size_t *ar_rdata)
{
    b_init(w);
    b_u16(w, 0x1234u);              /* id */
    b_u16(w, 0x8180u);              /* QR=1 RD=1 RA=1 */
    b_u16(w, 1u);                   /* qdcount */
    b_u16(w, 1u);                   /* ancount */
    b_u16(w, 1u);                   /* nscount */
    b_u16(w, 1u);                   /* arcount */

    *qname_off = w->n;              /* 12 */
    b_name(w, "example.com");
    b_u16(w, 1u);                   /* QTYPE  = A  */
    b_u16(w, 1u);                   /* QCLASS = IN */

    b_ptr(w, *qname_off);           /* answer owner, compressed */
    b_u16(w, 1u);                   /* TYPE  = A  */
    b_u16(w, 1u);                   /* CLASS = IN */
    b_u32(w, 300u);
    b_u16(w, 4u);
    *an_rdata = w->n;
    b_ip4(w, 93, 184, 216, 34);

    b_name(w, "example.com");       /* authority owner, uncompressed */
    b_u16(w, 2u);                   /* TYPE  = NS */
    b_u16(w, 1u);
    b_u32(w, 3600u);
    b_u16(w, 8u);
    *ns_rdata = w->n;
    b_name(w, "ns.com");

    b_ptr(w, *qname_off);           /* additional owner, compressed */
    b_u16(w, 16u);                  /* TYPE  = TXT */
    b_u16(w, 1u);
    b_u32(w, 60u);
    b_u16(w, 5u);
    *ar_rdata = w->n;
    b_u8(w, 4u);
    b_bytes(w, "test", 4);
}

/* ───────────────  ARP  ─────────────── */

static void test_arp(void)
{
    static const unsigned char sha[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    static const unsigned char zeros[6] = {0, 0, 0, 0, 0, 0};
    static const unsigned char reply_sha[6] = {0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    buf_t w;
    rawsock_proto_arp_t a;
    rawsock_proto_err_t err;
    size_t i;

    build_arp_request(&w);
    CHECK(w.n == RAWSOCK_PROTO_ARP_LEN);

    memset(&a, 0xA5, sizeof a);
    err = RAWSOCK_PROTO_ERR_ARG;
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);
    CHECK(err == RAWSOCK_PROTO_OK);
    CHECK(a.htype == RAWSOCK_PROTO_ARP_HTYPE_ETHERNET);
    CHECK(a.ptype == RAWSOCK_PROTO_ARP_PTYPE_IPV4);
    CHECK(a.hlen == RAWSOCK_PROTO_ARP_HLEN);
    CHECK(a.plen == RAWSOCK_PROTO_ARP_PLEN);
    CHECK(a.oper == RAWSOCK_PROTO_ARP_OPER_REQUEST);
    CHECK(memcmp(a.sha, sha, 6) == 0);
    CHECK(a.spa[0] == 192 && a.spa[1] == 168 && a.spa[2] == 1 && a.spa[3] == 10);
    CHECK(memcmp(a.tha, zeros, 6) == 0);
    CHECK(a.tpa[0] == 192 && a.tpa[1] == 168 && a.tpa[2] == 1 && a.tpa[3] == 1);

    /* A NULL reason out-parameter is always accepted. */
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, NULL) == 0);

    /* Trailing Ethernet padding is ignored. */
    b_fill(&w, 18u);
    CHECK(w.n == 46u);
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);

    build_arp_reply(&w);
    memset(&a, 0, sizeof a);
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);
    CHECK(a.oper == RAWSOCK_PROTO_ARP_OPER_REPLY);
    CHECK(memcmp(a.sha, reply_sha, 6) == 0);
    CHECK(memcmp(a.tha, sha, 6) == 0);
    CHECK(a.spa[0] == 192 && a.spa[3] == 1);
    CHECK(a.tpa[0] == 192 && a.tpa[3] == 10);

    /* Every short length fails safely and leaves the output alone. */
    for (i = 0; i < RAWSOCK_PROTO_ARP_LEN; i++) {
        memset(&a, 0xA5, sizeof a);
        err = RAWSOCK_PROTO_OK;
        CHECK(rawsock_proto_arp_parse(w.b, i, &a, &err) == -1);
        CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
        CHECK(untouched(&a, sizeof a));
    }

    /* Illegal field values: htype, ptype, hlen, plen. */
    build_arp_request(&w);

    w.b[1] = 0x06u;                        /* htype = 6 (IEEE 802) */
    memset(&a, 0xA5, sizeof a);
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_FIELD);
    CHECK(untouched(&a, sizeof a));
    w.b[1] = 0x01u;
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);

    w.b[2] = 0x86u;                        /* ptype = 0x86dd (IPv6) */
    w.b[3] = 0xDDu;
    memset(&a, 0xA5, sizeof a);
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_FIELD);
    CHECK(untouched(&a, sizeof a));
    w.b[2] = 0x08u;
    w.b[3] = 0x00u;
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);

    w.b[4] = 8u;                           /* hlen = 8 */
    memset(&a, 0xA5, sizeof a);
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_FIELD);
    CHECK(untouched(&a, sizeof a));
    w.b[4] = 6u;
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);

    w.b[5] = 16u;                          /* plen = 16 */
    memset(&a, 0xA5, sizeof a);
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_FIELD);
    CHECK(untouched(&a, sizeof a));
    w.b[5] = 4u;
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);

    /* Unknown operation codes are reported verbatim, not rejected. */
    w.b[6] = 0x00u;
    w.b[7] = 0x08u;                        /* oper = 8 (InARP) */
    CHECK(rawsock_proto_arp_parse(w.b, w.n, &a, &err) == 0);
    CHECK(a.oper == 8u);

    /* Arguments. */
    memset(&a, 0xA5, sizeof a);
    CHECK(rawsock_proto_arp_parse(NULL, w.n, &a, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(untouched(&a, sizeof a));
    CHECK(rawsock_proto_arp_parse(w.b, w.n, NULL, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_arp_parse(NULL, 0, NULL, NULL) == -1);
}

/* ───────────────  ICMPv6  ─────────────── */

static void test_icmp6(void)
{
    buf_t w;
    rawsock_proto_icmp6_t c;
    rawsock_proto_err_t err;
    size_t i;

    build_icmp6(&w, 135u, 0u, 0x1234u, 0xDEADBEEFu);   /* neighbour solicit */
    CHECK(w.n == RAWSOCK_PROTO_ICMP6_LEN);

    memset(&c, 0xA5, sizeof c);
    err = RAWSOCK_PROTO_ERR_ARG;
    CHECK(rawsock_proto_icmp6_parse(w.b, w.n, &c, &err) == 0);
    CHECK(err == RAWSOCK_PROTO_OK);
    CHECK(c.type == 135u);
    CHECK(c.code == 0u);
    CHECK(c.check == 0x1234u);
    CHECK(c.body == 0xDEADBEEFu);
    CHECK(rawsock_proto_icmp6_parse(w.b, w.n, &c, NULL) == 0);

    /* Echo request: the body word carries id and sequence. */
    build_icmp6(&w, 128u, 0u, 0xABCDu, 0x00010002u);
    memset(&c, 0, sizeof c);
    CHECK(rawsock_proto_icmp6_parse(w.b, w.n, &c, &err) == 0);
    CHECK(c.type == 128u && c.code == 0u);
    CHECK(c.check == 0xABCDu);
    CHECK(c.body == 0x00010002u);

    /* A longer message parses fine; the tail is ignored. */
    b_fill(&w, 40u);
    CHECK(rawsock_proto_icmp6_parse(w.b, w.n, &c, &err) == 0);

    build_icmp6(&w, 135u, 0u, 0x1234u, 0xDEADBEEFu);
    for (i = 0; i < RAWSOCK_PROTO_ICMP6_LEN; i++) {
        memset(&c, 0xA5, sizeof c);
        err = RAWSOCK_PROTO_OK;
        CHECK(rawsock_proto_icmp6_parse(w.b, i, &c, &err) == -1);
        CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
        CHECK(untouched(&c, sizeof c));
    }

    memset(&c, 0xA5, sizeof c);
    CHECK(rawsock_proto_icmp6_parse(NULL, w.n, &c, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(untouched(&c, sizeof c));
    CHECK(rawsock_proto_icmp6_parse(w.b, w.n, NULL, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_icmp6_parse(NULL, 0, NULL, NULL) == -1);
}

/* ───────────────  IGMP  ─────────────── */

static void test_igmp(void)
{
    buf_t w;
    rawsock_proto_igmp_t g;
    rawsock_proto_err_t err;
    size_t i;

    /* IGMPv2 query: exactly 8 bytes. */
    build_igmp(&w, RAWSOCK_PROTO_IGMP_TYPE_QUERY, 0u, 0x0EEBu, 224, 0, 0, 1);
    CHECK(w.n == RAWSOCK_PROTO_IGMP_LEN);
    memset(&g, 0xA5, sizeof g);
    err = RAWSOCK_PROTO_ERR_ARG;
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(err == RAWSOCK_PROTO_OK);
    CHECK(g.type == RAWSOCK_PROTO_IGMP_TYPE_QUERY);
    CHECK(g.code == 0u);
    CHECK(g.check == 0x0EEBu);
    CHECK(g.version == 2u);
    CHECK(g.has_group == 1u);
    CHECK(g.group[0] == 224 && g.group[1] == 0 && g.group[2] == 0 &&
          g.group[3] == 1);
    CHECK(g.s_flag == 0u && g.qrv == 0u && g.qqic == 0u);
    CHECK(g.nsrc == 0u && g.ngroups == 0u);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, NULL) == 0);

    /* A query cut inside the v3 header is read as v2: same first 8 bytes. */
    b_fill(&w, 3u);
    CHECK(w.n == 11u);
    memset(&g, 0, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(g.version == 2u);
    CHECK(g.has_group == 1u);
    CHECK(g.group[0] == 224 && g.group[3] == 1);
    CHECK(g.nsrc == 0u);

    /* IGMPv2 report and leave, IGMPv1 report. */
    build_igmp(&w, RAWSOCK_PROTO_IGMP_TYPE_V2_REPORT, 0u, 0x1234u,
               239, 1, 2, 3);
    memset(&g, 0, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(g.version == 2u && g.has_group == 1u);
    CHECK(g.group[0] == 239 && g.group[1] == 1 && g.group[2] == 2 &&
          g.group[3] == 3);

    build_igmp(&w, RAWSOCK_PROTO_IGMP_TYPE_V2_LEAVE, 0u, 0x4321u,
               224, 0, 0, 22);
    memset(&g, 0, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(g.version == 2u && g.has_group == 1u);
    CHECK(g.group[0] == 224 && g.group[3] == 22);

    build_igmp(&w, RAWSOCK_PROTO_IGMP_TYPE_V1_REPORT, 0u, 0x1111u,
               224, 0, 0, 9);
    memset(&g, 0, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(g.version == 1u && g.has_group == 1u);
    CHECK(g.group[0] == 224 && g.group[3] == 9);

    /* IGMPv3 query without sources: S=1, QRV=3, QQIC=0x7e. */
    build_igmp3_query(&w, 0x0Bu, 0x7Eu, 0u, 0u);
    CHECK(w.n == RAWSOCK_PROTO_IGMP3_QUERY_LEN);
    memset(&g, 0, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(g.version == 3u);
    CHECK(g.has_group == 1u);
    CHECK(g.group[0] == 224 && g.group[3] == 1);
    CHECK(g.s_flag == 1u);
    CHECK(g.qrv == 3u);
    CHECK(g.qqic == 0x7Eu);
    CHECK(g.nsrc == 0u);

    /* IGMPv3 query with two sources. */
    build_igmp3_query(&w, 0x02u, 0x64u, 2u, 2u);
    CHECK(w.n == 20u);
    memset(&g, 0, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(g.version == 3u && g.s_flag == 0u && g.qrv == 2u);
    CHECK(g.qqic == 0x64u && g.nsrc == 2u);

    /* Declared sources that are not there: rejected, never read. */
    build_igmp3_query(&w, 0x02u, 0x64u, 3u, 1u);
    CHECK(w.n == 16u);
    memset(&g, 0xA5, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
    CHECK(untouched(&g, sizeof g));

    /* IGMPv3 report: bytes 4..7 are reserved + group-record count. */
    b_init(&w);
    b_u8(&w, RAWSOCK_PROTO_IGMP_TYPE_V3_REPORT);
    b_u8(&w, 0u);
    b_u16(&w, 0x1234u);
    b_u16(&w, 0xAABBu);              /* reserved, must not become a group */
    b_u16(&w, 2u);                   /* number of group records */
    CHECK(w.n == RAWSOCK_PROTO_IGMP_LEN);
    memset(&g, 0xA5, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == 0);
    CHECK(g.version == 3u);
    CHECK(g.has_group == 0u);
    CHECK(g.group[0] == 0 && g.group[1] == 0 && g.group[2] == 0 &&
          g.group[3] == 0);
    CHECK(g.ngroups == 2u);
    CHECK(g.check == 0x1234u);

    /* Unknown types. */
    build_igmp(&w, 0x1Fu, 0u, 0u, 224, 0, 0, 1);
    memset(&g, 0xA5, sizeof g);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_FIELD);
    CHECK(untouched(&g, sizeof g));

    build_igmp(&w, 0x00u, 0u, 0u, 0, 0, 0, 0);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_FIELD);

    build_igmp(&w, 0xFFu, 0u, 0u, 0, 0, 0, 0);
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, &g, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_FIELD);

    /* Truncation. */
    build_igmp(&w, RAWSOCK_PROTO_IGMP_TYPE_V2_REPORT, 0u, 0u, 224, 0, 0, 1);
    for (i = 0; i < RAWSOCK_PROTO_IGMP_LEN; i++) {
        memset(&g, 0xA5, sizeof g);
        err = RAWSOCK_PROTO_OK;
        CHECK(rawsock_proto_igmp_parse(w.b, i, &g, &err) == -1);
        CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
        CHECK(untouched(&g, sizeof g));
    }

    /* Arguments. */
    memset(&g, 0xA5, sizeof g);
    CHECK(rawsock_proto_igmp_parse(NULL, w.n, &g, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(untouched(&g, sizeof g));
    CHECK(rawsock_proto_igmp_parse(w.b, w.n, NULL, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_igmp_parse(NULL, 0, NULL, NULL) == -1);
}

/* ───────────────  DNS: header  ─────────────── */

static void test_dns_header(void)
{
    buf_t w;
    rawsock_proto_dns_hdr_t h;
    rawsock_proto_err_t err;
    size_t i;

    b_init(&w);
    b_u16(&w, 0xBEEFu);              /* id */
    b_u16(&w, 0xFFB5u);              /* QR AA TC RD RA AD CD RCODE=5 */
    b_u16(&w, 1u);
    b_u16(&w, 2u);
    b_u16(&w, 3u);
    b_u16(&w, 4u);
    CHECK(w.n == RAWSOCK_PROTO_DNS_HDR_LEN);

    memset(&h, 0xA5, sizeof h);
    err = RAWSOCK_PROTO_ERR_ARG;
    CHECK(rawsock_proto_dns_parse_header(w.b, w.n, &h, &err) == 0);
    CHECK(err == RAWSOCK_PROTO_OK);
    CHECK(h.id == 0xBEEFu);
    CHECK(h.flags == 0xFFB5u);
    CHECK(h.qdcount == 1u && h.ancount == 2u);
    CHECK(h.nscount == 3u && h.arcount == 4u);
    CHECK(h.qr == 1u);
    CHECK(h.opcode == 15u);
    CHECK(h.aa == 1u && h.tc == 1u && h.rd == 1u && h.ra == 1u);
    CHECK(h.z == 0u && h.ad == 1u && h.cd == 1u);
    CHECK(h.rcode == 5u);
    CHECK(rawsock_proto_dns_parse_header(w.b, w.n, &h, NULL) == 0);

    /* A plain query: QR=0, RD=1, everything else clear. */
    b_init(&w);
    b_u16(&w, 0x0001u);
    b_u16(&w, 0x0100u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    memset(&h, 0, sizeof h);
    CHECK(rawsock_proto_dns_parse_header(w.b, w.n, &h, &err) == 0);
    CHECK(h.qr == 0u && h.opcode == 0u && h.rd == 1u);
    CHECK(h.aa == 0u && h.tc == 0u && h.ra == 0u && h.rcode == 0u);

    for (i = 0; i < RAWSOCK_PROTO_DNS_HDR_LEN; i++) {
        memset(&h, 0xA5, sizeof h);
        err = RAWSOCK_PROTO_OK;
        CHECK(rawsock_proto_dns_parse_header(w.b, i, &h, &err) == -1);
        CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
        CHECK(untouched(&h, sizeof h));
    }

    memset(&h, 0xA5, sizeof h);
    CHECK(rawsock_proto_dns_parse_header(NULL, w.n, &h, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(untouched(&h, sizeof h));
    CHECK(rawsock_proto_dns_parse_header(w.b, w.n, NULL, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_dns_parse_header(NULL, 0, NULL, NULL) == -1);
}

/* ───────────────  DNS: names  ─────────────── */

static void test_dns_names(void)
{
    static const unsigned len_ok[4]  = {63, 63, 63, 61};  /* wire = 255 */
    static const unsigned len_bad[4] = {63, 63, 63, 63};  /* wire = 257 */
    buf_t w;
    char out[64];
    char big[RAWSOCK_PROTO_DNS_NAME_MAX + 1];
    rawsock_proto_err_t err;
    size_t next;
    size_t i;

    /* Plain name. */
    b_init(&w);
    b_name(&w, "www.example.com");
    CHECK(w.n == 17u);
    memset(out, 0xA5, sizeof out);
    next = 999u;
    err = RAWSOCK_PROTO_ERR_ARG;
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == 0);
    CHECK(err == RAWSOCK_PROTO_OK);
    CHECK(strcmp(out, "www.example.com") == 0);
    CHECK(next == 17u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, NULL,
                                      NULL) == 0);

    /* Root name. */
    b_init(&w);
    b_u8(&w, 0u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == 0);
    CHECK(strcmp(out, ".") == 0);
    CHECK(next == 1u);

    /* One compression pointer. */
    b_init(&w);
    b_name(&w, "www.com");           /* 9 bytes at offset 0 */
    b_ptr(&w, 0u);                   /* 2 bytes at offset 9 */
    CHECK(w.n == 11u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 9u, out, sizeof out, &next,
                                      &err) == 0);
    CHECK(strcmp(out, "www.com") == 0);
    CHECK(next == 11u);

    /* Two pointers in a row, then the real name. */
    b_init(&w);
    b_ptr(&w, 6u);                   /* 0..1  -> 6  */
    b_fill(&w, 4u);                  /* 2..5  filler */
    b_ptr(&w, 16u);                  /* 6..7  -> 16 */
    b_fill(&w, 8u);                  /* 8..15 filler */
    b_name(&w, "ns.example.com");    /* 16..31 */
    CHECK(w.n == 32u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == 0);
    CHECK(strcmp(out, "ns.example.com") == 0);
    CHECK(next == 2u);

    /* A pointer may also point forward; termination is still guaranteed. */
    b_init(&w);
    b_ptr(&w, 2u);                   /* 0..1 -> 2 */
    b_name(&w, "fwd.test");          /* 2..  */
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == 0);
    CHECK(strcmp(out, "fwd.test") == 0);
    CHECK(next == 2u);

    /* Pointer target outside the message. */
    b_init(&w);
    b_u8(&w, 0xC0u);
    b_u8(&w, 0x40u);                 /* target 64, message is 2 bytes */
    memset(out, 0xA5, sizeof out);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_BOUNDS);
    CHECK(untouched(out, sizeof out));

    /* Target exactly at the end is out of bounds too. */
    b_init(&w);
    b_u8(&w, 0xC0u);
    b_u8(&w, 0x02u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_BOUNDS);

    /* Self-referencing pointer: a cycle. */
    b_init(&w);
    b_u8(&w, 0xC0u);
    b_u8(&w, 0x00u);                 /* -> itself */
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_LOOP);

    /* Two-node cycle. */
    b_init(&w);
    b_ptr(&w, 2u);                   /* 0..1 -> 2 */
    b_ptr(&w, 0u);                   /* 2..3 -> 0 */
    CHECK(w.n == 4u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_LOOP);

    /* A cycle reached through a valid label prefix is caught as well. */
    b_init(&w);
    b_label(&w, "ok");               /* 0..2 */
    b_ptr(&w, 3u);                   /* 3..4 -> 3 */
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_LOOP);

    /* Distinct pointer chain: exactly the budget is fine. */
    b_init(&w);
    for (i = 0; i < RAWSOCK_PROTO_DNS_MAX_PTR; i++) b_ptr(&w, 2u * (i + 1u));
    b_u8(&w, 0u);                    /* root at the end of the chain */
    CHECK(w.n == 2u * RAWSOCK_PROTO_DNS_MAX_PTR + 1u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == 0);
    CHECK(strcmp(out, ".") == 0);
    CHECK(next == 2u);

    /* One pointer more than the budget: rejected, no spinning. */
    b_init(&w);
    for (i = 0; i < (size_t)RAWSOCK_PROTO_DNS_MAX_PTR + 1u; i++)
        b_ptr(&w, 2u * (i + 1u));
    b_u8(&w, 0u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_LOOP);

    /* Reserved label types. */
    b_init(&w);
    b_u8(&w, 0x40u);
    b_u8(&w, 0x01u);
    b_u8(&w, 'a');
    b_u8(&w, 0u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_NAME);

    b_init(&w);
    b_u8(&w, 0x80u);
    b_u8(&w, 0x01u);
    b_u8(&w, 'a');
    b_u8(&w, 0u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_NAME);

    /* Label that runs off the end. */
    b_init(&w);
    b_u8(&w, 5u);
    b_u8(&w, 'a');
    b_u8(&w, 'b');
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);

    /* Pointer with a missing second byte. */
    b_init(&w);
    b_u8(&w, 0xC0u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);

    /* Name that never terminates. */
    b_init(&w);
    b_u8(&w, 1u);
    b_u8(&w, 'a');
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);

    /* Longest legal name: 255 wire octets, 253 presentation characters. */
    b_init(&w);
    b_labels(&w, len_ok, 4u);
    CHECK(w.n == 255u);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, big, sizeof big, &next,
                                      &err) == 0);
    CHECK(strlen(big) == 253u);
    CHECK(next == 255u);

    /* One octet more is malformed. */
    b_init(&w);
    b_labels(&w, len_bad, 4u);
    CHECK(w.n == 257u);
    memset(big, 0xA5, sizeof big);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, big, sizeof big, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_NAME);
    CHECK(untouched(big, sizeof big));

    /* Caller buffer too small. */
    b_init(&w);
    b_name(&w, "www.example.com");   /* 15 characters + NUL = 16 bytes */
    memset(out, 0xA5, sizeof out);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, 8u, &next, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_LIMIT);
    CHECK(untouched(out, sizeof out));
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, 15u, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_LIMIT);
    CHECK(untouched(out, sizeof out));
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, 16u, &next,
                                      &err) == 0);
    CHECK(strcmp(out, "www.example.com") == 0);

    /* Arguments and offsets. */
    CHECK(rawsock_proto_dns_read_name(NULL, w.n, 0u, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, NULL, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, 0u, out, 0u, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, w.n, out, sizeof out, &next,
                                      &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_BOUNDS);
    CHECK(rawsock_proto_dns_read_name(w.b, w.n, w.n + 1000u, out, sizeof out,
                                      &next, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_BOUNDS);
}

/* ───────────────  DNS: walker  ─────────────── */

static void test_dns_walker(void)
{
    buf_t w;
    rawsock_proto_dns_iter_t it;
    rawsock_proto_dns_q_t q;
    rawsock_proto_dns_rr_t rr;
    rawsock_proto_err_t err;
    size_t qname_off = 0, an_rdata = 0, ns_rdata = 0, ar_rdata = 0;

    build_dns_full(&w, &qname_off, &an_rdata, &ns_rdata, &ar_rdata);
    CHECK(qname_off == 12u);

    memset(&it, 0xA5, sizeof it);
    err = RAWSOCK_PROTO_ERR_ARG;
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    CHECK(err == RAWSOCK_PROTO_OK);
    CHECK(it.msg == w.b && it.len == w.n);
    CHECK(it.off == RAWSOCK_PROTO_DNS_HDR_LEN);
    CHECK(it.hdr.id == 0x1234u && it.hdr.flags == 0x8180u);
    CHECK(it.hdr.qr == 1u && it.hdr.rd == 1u && it.hdr.ra == 1u);
    CHECK(it.q_left == 1u && it.an_left == 1u);
    CHECK(it.ns_left == 1u && it.ar_left == 1u);
    CHECK(it.failed == 0u);
    CHECK(rawsock_proto_dns_iter_done(&it) == 0);

    /* Question. */
    memset(&q, 0xA5, sizeof q);
    CHECK(rawsock_proto_dns_iter_next_question(&it, &q, &err) == 0);
    CHECK(err == RAWSOCK_PROTO_OK);
    CHECK(strcmp(q.name, "example.com") == 0);
    CHECK(q.type == 1u && q.rr_class == 1u);
    CHECK(it.section == RAWSOCK_PROTO_DNS_SEC_QUESTION);
    CHECK(it.q_left == 0u);

    /* Answer: owner name comes from a compression pointer. */
    memset(&rr, 0xA5, sizeof rr);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == 0);
    CHECK(strcmp(rr.name, "example.com") == 0);
    CHECK(rr.type == 1u && rr.rr_class == 1u);
    CHECK(rr.ttl == 300u);
    CHECK(rr.rdlength == 4u);
    CHECK(rr.rdata_off == an_rdata);
    CHECK(rr.rdata == w.b + an_rdata);
    CHECK(rr.rdata[0] == 93u && rr.rdata[1] == 184u);
    CHECK(rr.rdata[2] == 216u && rr.rdata[3] == 34u);
    CHECK(it.section == RAWSOCK_PROTO_DNS_SEC_ANSWER);
    CHECK(it.an_left == 0u);

    /* Authority: owner name written out in full. */
    memset(&rr, 0, sizeof rr);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == 0);
    CHECK(strcmp(rr.name, "example.com") == 0);
    CHECK(rr.type == 2u && rr.ttl == 3600u && rr.rdlength == 8u);
    CHECK(rr.rdata_off == ns_rdata);
    CHECK(it.section == RAWSOCK_PROTO_DNS_SEC_AUTHORITY);
    CHECK(it.ns_left == 0u);

    /* Additional. */
    memset(&rr, 0, sizeof rr);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == 0);
    CHECK(strcmp(rr.name, "example.com") == 0);
    CHECK(rr.type == 16u && rr.ttl == 60u && rr.rdlength == 5u);
    CHECK(rr.rdata_off == ar_rdata);
    CHECK(memcmp(rr.rdata, "\x04test", 5) == 0);
    CHECK(it.section == RAWSOCK_PROTO_DNS_SEC_ADDITIONAL);
    CHECK(it.ar_left == 0u);
    CHECK(it.off == w.n);

    /* Everything consumed. */
    CHECK(rawsock_proto_dns_iter_done(&it) == 1);
    memset(&rr, 0xA5, sizeof rr);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_END);
    CHECK(untouched(&rr, sizeof rr));
    CHECK(rawsock_proto_dns_iter_next_question(&it, &q, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_END);
    CHECK(it.failed == 0u);

    /* A record with no RDATA at all is fine. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x8400u);
    b_u16(&w, 0u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_u8(&w, 0u);                    /* root owner name */
    b_u16(&w, 2u);
    b_u16(&w, 1u);
    b_u32(&w, 0u);
    b_u16(&w, 0u);                   /* rdlength 0 */
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == 0);
    CHECK(strcmp(rr.name, ".") == 0);
    CHECK(rr.rdlength == 0u);
    CHECK(rr.rdata_off == w.n);
    CHECK(rawsock_proto_dns_iter_done(&it) == 1);

    /* RDLENGTH that exactly fills the message is accepted. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x8400u);
    b_u16(&w, 0u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_u8(&w, 0u);
    b_u16(&w, 1u);
    b_u16(&w, 1u);
    b_u32(&w, 42u);
    b_u16(&w, 4u);
    b_ip4(&w, 10, 0, 0, 1);
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == 0);
    CHECK(rr.ttl == 42u && rr.rdlength == 4u);
    CHECK(it.off == w.n);
}

/* ───────────────  DNS: walker failure modes  ─────────────── */

static void test_dns_walker_errors(void)
{
    buf_t w;
    rawsock_proto_dns_iter_t it;
    rawsock_proto_dns_q_t q;
    rawsock_proto_dns_rr_t rr;
    rawsock_proto_err_t err;
    size_t i;
    unsigned iterations;

    /* Header truncated: the walker is left closed. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x0100u);
    for (i = 0; i < RAWSOCK_PROTO_DNS_HDR_LEN; i++) {
        memset(&it, 0xA5, sizeof it);
        err = RAWSOCK_PROTO_OK;
        CHECK(rawsock_proto_dns_iter_open(&it, w.b, i, &err) == -1);
        CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
        CHECK(it.failed == 1u);
        CHECK(rawsock_proto_dns_iter_done(&it) == 1);
        CHECK(rawsock_proto_dns_iter_next_question(&it, &q, &err) == -1);
        CHECK(err == RAWSOCK_PROTO_ERR_STATE);
        CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == -1);
        CHECK(err == RAWSOCK_PROTO_ERR_STATE);
    }

    /* NULL arguments leave the walker untouched and unpoisoned. */
    build_dns_full(&w, &i, &i, &i, &i);
    memset(&it, 0xA5, sizeof it);
    CHECK(rawsock_proto_dns_iter_open(&it, NULL, w.n, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(untouched(&it, sizeof it));
    CHECK(rawsock_proto_dns_iter_open(NULL, w.b, w.n, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_dns_iter_done(NULL) == 1);

    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    CHECK(rawsock_proto_dns_iter_next_question(&it, NULL, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_dns_iter_next_question(NULL, &q, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, NULL, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_ARG);
    CHECK(it.failed == 0u);

    /* Records before questions: refused, and the walker is poisoned. */
    memset(&rr, 0xA5, sizeof rr);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_STATE);
    CHECK(untouched(&rr, sizeof rr));
    CHECK(it.failed == 1u);
    CHECK(rawsock_proto_dns_iter_done(&it) == 1);

    /* qdcount announces a question that is not there. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x0100u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    memset(&q, 0xA5, sizeof q);
    CHECK(rawsock_proto_dns_iter_next_question(&it, &q, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
    CHECK(untouched(&q, sizeof q));
    CHECK(it.failed == 1u);
    CHECK(rawsock_proto_dns_iter_done(&it) == 1);
    CHECK(rawsock_proto_dns_iter_next_question(&it, &q, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_STATE);

    /* Question cut inside QTYPE/QCLASS. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x0100u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_label(&w, "a");
    b_u8(&w, 0u);                    /* name: 3 bytes */
    b_u16(&w, 1u);                   /* QTYPE only, QCLASS missing */
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    memset(&q, 0xA5, sizeof q);
    CHECK(rawsock_proto_dns_iter_next_question(&it, &q, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
    CHECK(untouched(&q, sizeof q));

    /* Record cut inside the fixed 10-byte part. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x8400u);
    b_u16(&w, 0u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_label(&w, "abc");              /* name: 5 bytes */
    b_u8(&w, 0u);
    b_fill(&w, 7u);                  /* only 7 of the 10 fixed bytes */
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    memset(&rr, 0xA5, sizeof rr);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
    CHECK(untouched(&rr, sizeof rr));
    CHECK(it.failed == 1u);

    /* RDLENGTH larger than what is left: never read, just rejected. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x8400u);
    b_u16(&w, 0u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_u8(&w, 0u);                    /* root owner name */
    b_u16(&w, 1u);
    b_u16(&w, 1u);
    b_u32(&w, 42u);
    b_u16(&w, 4u);                   /* claims 4 bytes */
    b_u16(&w, 0x0A0Au);              /* only 2 are present */
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    memset(&rr, 0xA5, sizeof rr);
    CHECK(rawsock_proto_dns_iter_next_rr(&it, &rr, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_BOUNDS);
    CHECK(untouched(&rr, sizeof rr));
    CHECK(it.failed == 1u);

    /* A question whose name loops: the walker stops instead of spinning. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x0100u);
    b_u16(&w, 1u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    b_ptr(&w, 12u);                  /* name at 12 points at itself */
    b_u16(&w, 1u);
    b_u16(&w, 1u);
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    memset(&q, 0xA5, sizeof q);
    CHECK(rawsock_proto_dns_iter_next_question(&it, &q, &err) == -1);
    CHECK(err == RAWSOCK_PROTO_ERR_LOOP);
    CHECK(untouched(&q, sizeof q));
    CHECK(it.failed == 1u);

    /* Counts that lie about the message must not produce unbounded work. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x0100u);
    b_u16(&w, 0xFFFFu);
    b_u16(&w, 0xFFFFu);
    b_u16(&w, 0xFFFFu);
    b_u16(&w, 0xFFFFu);
    b_name(&w, "a");
    b_u16(&w, 1u);
    b_u16(&w, 1u);
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    iterations = 0u;
    while (!rawsock_proto_dns_iter_done(&it) && iterations < 1000u) {
        if (rawsock_proto_dns_iter_next_question(&it, &q, &err) != 0) break;
        iterations++;
    }
    CHECK(iterations == 1u);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
    CHECK(rawsock_proto_dns_iter_done(&it) == 1);

    /* Same story for records, and for a caller that ignores the return
     * value: done() flips to 1 as soon as the walker is poisoned. */
    b_init(&w);
    b_u16(&w, 1u);
    b_u16(&w, 0x8400u);
    b_u16(&w, 0u);
    b_u16(&w, 0xFFFFu);
    b_u16(&w, 0u);
    b_u16(&w, 0u);
    CHECK(rawsock_proto_dns_iter_open(&it, w.b, w.n, &err) == 0);
    iterations = 0u;
    while (!rawsock_proto_dns_iter_done(&it) && iterations < 1000u) {
        (void)rawsock_proto_dns_iter_next_rr(&it, &rr, &err);
        iterations++;
    }
    CHECK(iterations == 1u);
    CHECK(err == RAWSOCK_PROTO_ERR_TRUNC);
    CHECK(rawsock_proto_dns_iter_done(&it) == 1);
}

/* ───────────────  Diagnostics  ─────────────── */

static void test_strerror(void)
{
    static const rawsock_proto_err_t all[] = {
        RAWSOCK_PROTO_OK,
        RAWSOCK_PROTO_END,
        RAWSOCK_PROTO_ERR_ARG,
        RAWSOCK_PROTO_ERR_TRUNC,
        RAWSOCK_PROTO_ERR_FIELD,
        RAWSOCK_PROTO_ERR_BOUNDS,
        RAWSOCK_PROTO_ERR_NAME,
        RAWSOCK_PROTO_ERR_LOOP,
        RAWSOCK_PROTO_ERR_LIMIT,
        RAWSOCK_PROTO_ERR_STATE
    };
    size_t i;

    for (i = 0; i < sizeof all / sizeof all[0]; i++) {
        const char *s = rawsock_proto_strerror(all[i]);
        CHECK(s != NULL);
        CHECK(s[0] != '\0');
    }

    CHECK(strcmp(rawsock_proto_strerror(RAWSOCK_PROTO_OK), "Success") == 0);
    CHECK(strcmp(rawsock_proto_strerror(RAWSOCK_PROTO_END),
                 "No further DNS entries") == 0);
    CHECK(strcmp(rawsock_proto_strerror(RAWSOCK_PROTO_ERR_TRUNC),
                 "Buffer ends inside a required field") == 0);
    CHECK(rawsock_proto_strerror(RAWSOCK_PROTO_ERR_LOOP) != NULL);
    CHECK(rawsock_proto_strerror((rawsock_proto_err_t)999) != NULL);
    CHECK(rawsock_proto_strerror((rawsock_proto_err_t)42) != NULL);
}

/* ───────────────  Runner  ─────────────── */

int main(void)
{
    test_arp();
    test_icmp6();
    test_igmp();
    test_dns_header();
    test_dns_names();
    test_dns_walker();
    test_dns_walker_errors();
    test_strerror();

    if (g_failures) {
        fprintf(stderr, "offline_proto_test: %d check(s) failed\n", g_failures);
        return 1;
    }
    puts("offline_proto_test: all checks passed");
    return 0;
}
