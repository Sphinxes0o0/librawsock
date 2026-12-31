/**
 * @file fuzz_parse.c
 * @brief Offline fuzz harness for the rawsock parsers.
 *
 * Feeds random and mutated buffers to every offline entry point of the
 * library: the IPv4 / IPv6 / TCP / UDP / ICMP parsers, both checksums, the
 * address conversion helpers and the classic-PCAP reader.
 *
 * No socket is ever opened, no privilege is required and no external file is
 * read: the PCAP fixtures are written to an anonymous tmpfile() and read back
 * through the public reader API, exactly like tests/offline_pcap_test.c.
 *
 * Two modes:
 *   - default: a fixed-seed deterministic loop, so any finding is reproducible.
 *       iterations: -DRAWSOCK_FUZZ_ITERS=N  or  RAWSOCK_FUZZ_ITERS=N
 *       seed:       -DRAWSOCK_FUZZ_SEED=N  or  RAWSOCK_FUZZ_SEED=N
 *   - RAWSOCK_LIBFUZZER: exposes LLVMFuzzerTestOneInput() and lets libFuzzer
 *     drive the same harness with coverage guidance.
 *
 * Build & run (deterministic):
 *   clang -std=c11 -Wall -Wextra -o fuzz_parse tests/fuzz_parse.c
 *   ./fuzz_parse
 * Build & run (libFuzzer):
 *   clang -std=c11 -g -O1 -DRAWSOCK_LIBFUZZER \
 *         -fsanitize=fuzzer,address,undefined -o fuzz_parse tests/fuzz_parse.c
 *   ./fuzz_parse -max_total_time=60
 *
 * Besides the sanitizers, the harness checks the contracts the headers
 * document (bounds of the values a successful parse reports, NULL handling,
 * PCAP reader state transitions). A contract violation is reported on stderr
 * and makes the deterministic mode exit non-zero; under libFuzzer it aborts
 * so the offending input is recorded.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RAWSOCK_IMPLEMENTATION
#include "../rawsock.h"
#include "../rawsock_pcap.h"
#include "../rawsock_proto.h"

/* ───────────────  Tunables  ─────────────── */

#ifndef RAWSOCK_FUZZ_ITERS
#define RAWSOCK_FUZZ_ITERS 20000u
#endif

#ifndef RAWSOCK_FUZZ_SEED
#define RAWSOCK_FUZZ_SEED 0x1234abcdu
#endif

#define FUZZ_MAX_LEN   2048u    /* largest buffer the deterministic loop builds */
#define PCAP_IN_MAX   65536u    /* most input bytes written to a fixture        */
#define PCAP_FILE_CAP  8192u    /* size of the synthesised pcap fixture         */
#define PCAP_REC_CAP   4096u    /* caller buffer handed to rawsock_pcap_next()  */
#define PCAP_RECS_MAX    16     /* records read from one fixture                */

/* ───────────────  Contract violations  ─────────────── */

static unsigned long g_violations;

static void hexdump(const uint8_t* data, size_t len)
{
    size_t i, n = len < 64u ? len : 64u;
    for (i = 0; i < n; i++) fprintf(stderr, "%02x", data[i]);
    if (n < len) fprintf(stderr, "...(+%zu)", len - n);
}

static void violation(const char* what, const uint8_t* data, size_t len)
{
    g_violations++;
    fprintf(stderr, "fuzz_parse: contract violation: %s (len=%zu) input=", what, len);
    hexdump(data, len);
    fputc('\n', stderr);
#ifdef RAWSOCK_LIBFUZZER
    abort();   /* let libFuzzer save the input that broke the contract */
#endif
}

#define CONTRACT(cond, what, data, len)                                    \
    do {                                                                   \
        if (!(cond)) violation((what), (data), (len));                     \
    } while (0)

/* ───────────────  Deterministic PRNG  ─────────────── */

/* Only the deterministic driver needs these; libFuzzer supplies its own input. */
#ifndef RAWSOCK_LIBFUZZER
typedef struct { uint64_t s; } fuzz_rng_t;

static void rng_seed(fuzz_rng_t* r, uint64_t seed) { r->s = seed; }

/* splitmix64: tiny, well distributed and identical on every platform. */
static uint64_t rng_next(fuzz_rng_t* r)
{
    uint64_t z = (r->s += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static uint32_t rng_below(fuzz_rng_t* r, uint32_t bound)
{
    return bound ? (uint32_t)(rng_next(r) % (uint64_t)bound) : 0u;
}

/* ───────────────  Seed corpus  ─────────────── */

/* IPv4 + TCP: 192.168.1.10:12345 -> 8.8.8.8:443 (40 bytes). */
static const uint8_t k_ip4_tcp[40] = {
    0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00,
    0x40, 0x06, 0x00, 0x00, 192, 168, 1, 10,
    8, 8, 8, 8,
    0x30, 0x39, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x20, 0x00,
    0x00, 0x00, 0x00, 0x00
};

/* IPv6 + UDP: 2001:db8::1:8080 -> 2001:db8::2:53 (48 bytes). */
static const uint8_t k_ip6_udp[48] = {
    0x60, 0x00, 0x00, 0x00,             /* version 6, tc 0, flow 0   */
    0x00, 0x08,                         /* payload length = 8         */
    0x11,                               /* next header = UDP          */
    0x40,                               /* hop limit = 64             */
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x1f, 0x90, 0x00, 0x35, 0x00, 0x08, 0x12, 0x34
};

/* ICMP echo request (8 bytes). */
static const uint8_t k_icmp[8] = { 8, 0, 0xaa, 0x55, 0x12, 0x34, 0x00, 0x01 };

/* A valid classic pcap, little-endian on disk: global header + one 8-byte
 * record. Written in little-endian order so it stays valid on any host; the
 * reader detects the byte order itself. */
static const uint8_t k_pcap[48] = {
    0xd4, 0xc3, 0xb2, 0xa1,             /* magic 0xa1b2c3d4            */
    0x02, 0x00,                         /* version major 2             */
    0x04, 0x00,                         /* version minor 4             */
    0x00, 0x00, 0x00, 0x00,             /* thiszone                    */
    0x00, 0x00, 0x00, 0x00,             /* sigfigs                     */
    0xff, 0xff, 0x00, 0x00,             /* snaplen 65535               */
    0x01, 0x00, 0x00, 0x00,             /* linktype 1 (Ethernet)       */
    0x01, 0x00, 0x00, 0x00,             /* ts_sec 1                    */
    0x02, 0x00, 0x00, 0x00,             /* ts_subsec 2                 */
    0x08, 0x00, 0x00, 0x00,             /* incl_len 8                  */
    0x08, 0x00, 0x00, 0x00,             /* orig_len 8                  */
    0x08, 0x00, 0xaa, 0x55, 0x12, 0x34, 0x00, 0x01
};

/* A global header with no record behind it. */
static const uint8_t k_pcap_hdr_only[24] = {
    0xd4, 0xc3, 0xb2, 0xa1,
    0x02, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00
};

/* Short, header-ish fragments that exercise the truncation paths. */
static const uint8_t k_short4[4]  = { 0x45, 0x00, 0x00, 0x14 };
static const uint8_t k_short6[3]  = { 0x60, 0x00, 0x00 };
static const uint8_t k_short_l4[3] = { 0x30, 0x39, 0x01 };

typedef struct { const uint8_t* p; size_t n; } seed_t;

static const seed_t k_seeds[] = {
    { k_ip4_tcp,       sizeof k_ip4_tcp       },
    { k_ip6_udp,       sizeof k_ip6_udp       },
    { k_icmp,          sizeof k_icmp          },
    { k_pcap,          sizeof k_pcap          },
    { k_pcap_hdr_only, sizeof k_pcap_hdr_only },
    { k_short4,        sizeof k_short4        },
    { k_short6,        sizeof k_short6        },
    { k_short_l4,      sizeof k_short_l4      }
};

#define SEED_COUNT (sizeof k_seeds / sizeof k_seeds[0])
#endif /* !RAWSOCK_LIBFUZZER */

/* ───────────────  Packet parsers  ─────────────── */

static void fuzz_l4_chain(const void* payload, size_t payload_len,
                          const uint8_t* data, size_t len)
{
    rawsock_tcp_t  tcp;
    rawsock_udp_t  udp;
    rawsock_icmp_t icmp;

    if (rawsock_parse_tcp(payload, payload_len, &tcp) == 0)
        CONTRACT(payload_len >= RAWSOCK_TCP_HLEN, "tcp: accepted a short buffer", data, len);
    if (rawsock_parse_udp(payload, payload_len, &udp) == 0)
        CONTRACT(payload_len >= RAWSOCK_UDP_HLEN, "udp: accepted a short buffer", data, len);
    if (rawsock_parse_icmp(payload, payload_len, &icmp) == 0)
        CONTRACT(payload_len >= RAWSOCK_ICMP_HLEN, "icmp: accepted a short buffer", data, len);
}

static void fuzz_exact(const uint8_t* data, size_t len);

/* Walks the IPv6 extension-header chain. Guarded by the limit macro so the
 * harness still builds against a header without the walker. */
#ifdef RAWSOCK_IP6_EXT_MAX
static void fuzz_ip6_ext(const uint8_t* data, size_t len)
{
    rawsock_ip6_t ip6, ip6_before;
    uint8_t       proto = 0xEE, proto_before;
    const void*   payload = NULL;
    size_t        payload_len = 0;
    const void*   payload_before;
    size_t        payload_len_before;

    memset(&ip6, 0x5A, sizeof ip6);
    ip6_before        = ip6;
    proto_before      = proto;
    payload_before    = payload;
    payload_len_before = payload_len;

    if (rawsock_parse_ip6_ext(data, len, &ip6, &proto, &payload, &payload_len) == 0) {
        size_t off;
        CONTRACT(len >= RAWSOCK_IP6_HLEN, "ip6_ext: accepted a short buffer", data, len);
        CONTRACT((data[0] >> 4) == 6, "ip6_ext: accepted a non-IPv6 version", data, len);
        CONTRACT(payload != NULL && (const uint8_t*)payload >= data + RAWSOCK_IP6_HLEN &&
                 (const uint8_t*)payload <= data + len,
                 "ip6_ext: payload outside the buffer", data, len);
        off = (size_t)((const uint8_t*)payload - data);
        CONTRACT(payload_len == len - off, "ip6_ext: payload length", data, len);
        /* The walk stops at the first next-header that is not an extension
         * header, so the reported protocol can never be one of them. */
        switch (proto) {
        case RAWSOCK_IP6_EXT_HOPBYHOP:
        case RAWSOCK_IP6_EXT_ROUTING:
        case RAWSOCK_IP6_EXT_FRAGMENT:
        case RAWSOCK_IP6_EXT_ESP:
        case RAWSOCK_IP6_EXT_AH:
        case RAWSOCK_IP6_EXT_DSTOPTS:
        case RAWSOCK_IP6_EXT_MOBILITY:
        case RAWSOCK_IP6_EXT_HIP:
        case RAWSOCK_IP6_EXT_SHIM6:
            CONTRACT(0, "ip6_ext: reported an extension header as the protocol", data, len);
            break;
        default:
            break;
        }
        fuzz_l4_chain(payload, payload_len, data, len);
    } else {
        /* Documented: every output is left untouched on failure. */
        CONTRACT(memcmp(&ip6, &ip6_before, sizeof ip6) == 0 &&
                 proto == proto_before && payload == payload_before &&
                 payload_len == payload_len_before,
                 "ip6_ext: outputs modified on failure", data, len);
    }

    /* Every output is optional. */
    (void)rawsock_parse_ip6_ext(data, len, NULL, NULL, NULL, NULL);
    (void)rawsock_parse_ip6_ext(data, len, &ip6, NULL, NULL, NULL);
    (void)rawsock_parse_ip6_ext(data, len, NULL, &proto, &payload, &payload_len);
}
#endif /* RAWSOCK_IP6_EXT_MAX */

static void fuzz_packet_parsers(const uint8_t* data, size_t len)
{
    rawsock_ip4_t  ip4;
    rawsock_ip6_t  ip6;
    rawsock_tcp_t  tcp;
    rawsock_udp_t  udp;
    rawsock_icmp_t icmp;
    const void*    payload;
    size_t         payload_len;

    /* Every parser sees the whole buffer, whatever its length. */
    if (rawsock_parse_ip4(data, len, &ip4, &payload, &payload_len) == 0) {
        CONTRACT(ip4.version == 4, "ip4: accepted a non-IPv4 version", data, len);
        CONTRACT(ip4.ihl >= RAWSOCK_IP4_HLEN && (size_t)ip4.ihl <= len,
                 "ip4: header length out of range", data, len);
        CONTRACT(payload == (const void*)(data + ip4.ihl),
                 "ip4: payload pointer", data, len);
        CONTRACT(payload_len == len - (size_t)ip4.ihl,
                 "ip4: payload length", data, len);
        fuzz_l4_chain(payload, payload_len, data, len);
    }
    /* The three output-pointer shapes are all part of the API. */
    (void)rawsock_parse_ip4(data, len, &ip4, NULL, NULL);
    (void)rawsock_parse_ip4(data, len, &ip4, &payload, NULL);
    (void)rawsock_parse_ip4(data, len, &ip4, NULL, &payload_len);

    if (rawsock_parse_ip6(data, len, &ip6, &payload, &payload_len) == 0) {
        CONTRACT(len >= RAWSOCK_IP6_HLEN, "ip6: accepted a short buffer", data, len);
        CONTRACT(payload == (const void*)(data + RAWSOCK_IP6_HLEN),
                 "ip6: payload pointer", data, len);
        CONTRACT(payload_len == len - (size_t)RAWSOCK_IP6_HLEN,
                 "ip6: payload length", data, len);
        fuzz_l4_chain(payload, payload_len, data, len);
    }
    (void)rawsock_parse_ip6(data, len, &ip6, NULL, NULL);
    (void)rawsock_parse_ip6(data, len, &ip6, &payload, NULL);
    (void)rawsock_parse_ip6(data, len, &ip6, NULL, &payload_len);
#ifdef RAWSOCK_IP6_EXT_MAX
    fuzz_ip6_ext(data, len);
#endif

    if (rawsock_parse_tcp(data, len, &tcp) == 0)
        CONTRACT(len >= RAWSOCK_TCP_HLEN, "tcp: accepted a short buffer", data, len);
    if (rawsock_parse_udp(data, len, &udp) == 0)
        CONTRACT(len >= RAWSOCK_UDP_HLEN, "udp: accepted a short buffer", data, len);
    if (rawsock_parse_icmp(data, len, &icmp) == 0)
        CONTRACT(len >= RAWSOCK_ICMP_HLEN, "icmp: accepted a short buffer", data, len);
}

/* ───────────────  Checksums  ─────────────── */

static void fuzz_checksums(const uint8_t* data, size_t len)
{
    /* Address lengths the pseudo header explicitly rejects. */
    static const size_t bad_addr_len[] = { 0u, 1u, 3u, 5u, 8u, 15u, 17u, 32u, 64u };
    uint8_t  src[16], dst[16];
    uint8_t  proto = 0;
    size_t   i, sweep;

    CONTRACT(rawsock_cksum(data, 0) == 0xffffu, "cksum: empty length", data, len);
    if (len)
        CONTRACT(rawsock_cksum(NULL, len) == 0u, "cksum: NULL data", data, len);

    (void)rawsock_cksum(data, len);
    sweep = len < 24u ? len : 24u;               /* every short prefix length */
    for (i = 0; i <= sweep; i++) (void)rawsock_cksum(data, i);

    memset(src, 0, sizeof src);
    memset(dst, 0, sizeof dst);
    if (len) {
        size_t n = len < sizeof src ? len : sizeof src;
        memcpy(src, data, n);
        memcpy(dst, data + (len - n), n);
        proto = data[len - 1];
    }

    (void)rawsock_cksum_pseudo(src, dst, 4,  proto, data, len);
    (void)rawsock_cksum_pseudo(src, dst, 16, proto, data, len);
    (void)rawsock_cksum_pseudo(src, dst, 4,  proto, data, len / 2u);

    for (i = 0; i < sizeof bad_addr_len / sizeof bad_addr_len[0]; i++) {
        uint16_t c = rawsock_cksum_pseudo(src, dst, bad_addr_len[i], proto, data, len);
        CONTRACT(c == 0u, "cksum_pseudo: unsupported address length", data, len);
    }
    CONTRACT(rawsock_cksum_pseudo(NULL, dst, 4, proto, data, len) == 0u,
             "cksum_pseudo: NULL source", data, len);
    CONTRACT(rawsock_cksum_pseudo(src, NULL, 4, proto, data, len) == 0u,
             "cksum_pseudo: NULL destination", data, len);
    CONTRACT(rawsock_cksum_pseudo(src, dst, 4, proto, NULL, len) == 0u,
             "cksum_pseudo: NULL payload", data, len);
}

/* ───────────────  Address conversion  ─────────────── */

static void fuzz_addresses(const uint8_t* data, size_t len)
{
    /* Characters that matter to inet_pton, plus a little junk. */
    static const char charset[] = "0123456789abcdefABCDEF.:/% xX";
    static const char* const templates[] = {
        "127.0.0.1", "0.0.0.0", "255.255.255.255", "192.168.1.10",
        "::1", "::", "2001:db8::1", "fe80::1%eth0", "1:2:3:4:5:6:7:8",
        "::ffff:1.2.3.4", "not.an.ip", "1.2.3", "1.2.3.4.5", "0x7f.0.0.1", ""
    };
    static const size_t bin_lens[] = { 0u, 1u, 3u, 4u, 15u, 16u };
    uint8_t bin[16], back[16];
    char    text[64], out[64];
    size_t  i, j;

    /* ── ntop ── */
    memset(bin, 0, sizeof bin);
    if (len) {
        size_t n = len < sizeof bin ? len : sizeof bin;
        memcpy(bin, data, n);
    }
    for (i = 0; i < 3u; i++) {
        int af = (i == 0u) ? AF_INET : (i == 1u) ? AF_INET6 : AF_UNSPEC;
        size_t caps[5];
        caps[0] = 1u; caps[1] = 4u; caps[2] = 16u;
        caps[3] = 46u; caps[4] = sizeof out;
        for (j = 0; j < 5u; j++) {
            size_t cap = caps[j];
            memset(out, 0x7f, sizeof out);
            if (rawsock_ntop(bin, af, out, cap) == 0) {
                size_t width = (af == AF_INET6) ? 16u : 4u;
                CONTRACT(strlen(out) < cap, "ntop: string overruns the buffer", data, len);
                /* The text form must convert back to the same address. */
                memset(back, 0, sizeof back);
                CONTRACT(rawsock_pton(out, af, back, width) == 0,
                         "ntop: output is not parseable", data, len);
                CONTRACT(memcmp(bin, back, width) == 0,
                         "ntop/pton: round trip changed the address", data, len);
            }
        }
    }

    /* ── pton ── */
    for (i = 0; i < sizeof templates / sizeof templates[0]; i++) {
        size_t n = strlen(templates[i]);
        size_t at;
        if (n >= sizeof text) n = sizeof text - 1u;
        memcpy(text, templates[i], n);
        /* Perturb one character with one taken from the input. */
        at = n ? (size_t)((len ? data[i % len] : (uint8_t)i) % n) : 0u;
        if (n) text[at] = charset[(len ? data[(i + 1u) % len] : (uint8_t)i) % (sizeof charset - 1u)];
        text[n] = '\0';

        for (j = 0; j < sizeof bin_lens / sizeof bin_lens[0]; j++) {
            int af = (j & 1u) ? AF_INET6 : AF_INET;
            size_t need = (af == AF_INET6) ? 16u : 4u;
            memset(back, 0, sizeof back);
            if (rawsock_pton(text, af, back, bin_lens[j]) == 0)
                CONTRACT(bin_lens[j] >= need, "pton: wrote into a short buffer", data, len);
            (void)rawsock_pton(text, AF_UNSPEC, back, sizeof back);
        }
    }

    /* A string built straight from the input bytes: whatever it happens to
     * mean, converting it must stay inside `back`. */
    {
        size_t n = len < sizeof text - 1u ? len : sizeof text - 1u;
        for (i = 0; i < n; i++) {
            uint8_t c = data[i];
            text[i] = (i & 1u) ? (char)charset[c % (sizeof charset - 1u)]
                               : (char)((c >= 0x20u && c < 0x7fu) ? c : '.');
        }
        text[n] = '\0';
        memset(back, 0, sizeof back);
        (void)rawsock_pton(text, AF_INET,  back, sizeof back);
        (void)rawsock_pton(text, AF_INET6, back, sizeof back);
        (void)rawsock_pton(text, AF_INET,  back, 4u);
    }
}

/* ───────────────  PCAP reader  ─────────────── */

static uint8_t g_rec_buf[PCAP_REC_CAP];

/* Reads `file` back through the public reader API and feeds every record it
 * yields to the packet parsers. */
static void fuzz_pcap_stream(const uint8_t* file, size_t file_len, size_t rec_cap)
{
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t    rec, before;
    rawsock_pcap_status_t st;
    FILE* fp;
    int   i;

    if (rec_cap > PCAP_REC_CAP) rec_cap = PCAP_REC_CAP;

    fp = tmpfile();
    if (!fp) return;                       /* no writable temp dir: nothing to fuzz */
    if (file_len && fwrite(file, 1, file_len, fp) != file_len) { fclose(fp); return; }
    if (fflush(fp) != 0) { fclose(fp); return; }
    rewind(fp);

    st = rawsock_pcap_open(&r, fp);
    if (st != RAWSOCK_PCAP_OK) {
        CONTRACT(r.fp == NULL, "pcap: a failed open leaves the reader closed", file, file_len);
        memset(&rec, 0, sizeof rec);
        CONTRACT(rawsock_pcap_next(&r, g_rec_buf, rec_cap, &rec) == RAWSOCK_PCAP_ERR_STATE,
                 "pcap: next() on a closed reader", file, file_len);
        rawsock_pcap_close(&r);
        fclose(fp);
        return;
    }
    CONTRACT(r.fp == fp, "pcap: reader does not hold the caller's stream", file, file_len);

    for (i = 0; i < PCAP_RECS_MAX; i++) {
        memset(&rec, 0xA5, sizeof rec);
        before = rec;
        st = rawsock_pcap_next(&r, g_rec_buf, rec_cap, &rec);

        if (st == RAWSOCK_PCAP_OK) {
            CONTRACT(rec.data == (const void*)g_rec_buf,
                     "pcap: record data is not the caller's buffer", file, file_len);
            CONTRACT(rec.incl_len <= rec_cap && rec.incl_len <= r.snaplen &&
                     rec.incl_len <= rec.orig_len,
                     "pcap: record lengths out of range", file, file_len);
            (void)rawsock_pcap_ts_ns(&r, &rec);
            fuzz_exact(g_rec_buf, rec.incl_len);   /* records are packets too */
            continue;
        }

        CONTRACT(memcmp(&rec, &before, sizeof rec) == 0,
                 "pcap: *rec modified on a failed read", file, file_len);

        if (st == RAWSOCK_PCAP_EOF) {
            CONTRACT(r.eof == 1 && r.failed == 0, "pcap: EOF is not a failure", file, file_len);
            CONTRACT(rawsock_pcap_next(&r, g_rec_buf, rec_cap, &rec) == RAWSOCK_PCAP_EOF,
                     "pcap: EOF is not sticky", file, file_len);
        } else if (st != RAWSOCK_PCAP_ERR_ARG && st != RAWSOCK_PCAP_ERR_STATE) {
            CONTRACT(r.failed == 1, "pcap: a fatal status did not poison the reader",
                     file, file_len);
            CONTRACT(rawsock_pcap_next(&r, g_rec_buf, rec_cap, &rec) == RAWSOCK_PCAP_ERR_STATE,
                     "pcap: a poisoned reader kept reading", file, file_len);
        }
        break;
    }

    rawsock_pcap_close(&r);
    CONTRACT(r.fp == NULL, "pcap: close() left the reader open", file, file_len);
    fclose(fp);
}

/* Little writer used to synthesise pcap fixtures. */
typedef struct { uint8_t* b; size_t cap; size_t n; int be; } pw_t;

static void pw_init(pw_t* w, uint8_t* b, size_t cap, int be)
{
    w->b = b; w->cap = cap; w->n = 0; w->be = be;
}

static void pw_raw(pw_t* w, const void* p, size_t n)
{
    if (w->n >= w->cap) return;
    if (n > w->cap - w->n) n = w->cap - w->n;   /* truncate, never overflow */
    memcpy(w->b + w->n, p, n);
    w->n += n;
}

static void pw_u16(pw_t* w, uint16_t v)
{
    uint8_t t[2];
    if (w->be) { t[0] = (uint8_t)(v >> 8); t[1] = (uint8_t)v; }
    else       { t[0] = (uint8_t)v;       t[1] = (uint8_t)(v >> 8); }
    pw_raw(w, t, sizeof t);
}

static void pw_u32(pw_t* w, uint32_t v)
{
    uint8_t t[4];
    if (w->be) {
        t[0] = (uint8_t)(v >> 24); t[1] = (uint8_t)(v >> 16);
        t[2] = (uint8_t)(v >> 8);  t[3] = (uint8_t)v;
    } else {
        t[0] = (uint8_t)v;         t[1] = (uint8_t)(v >> 8);
        t[2] = (uint8_t)(v >> 16); t[3] = (uint8_t)(v >> 24);
    }
    pw_raw(w, t, sizeof t);
}

static uint8_t pick(const uint8_t* data, size_t len, size_t idx, uint8_t dflt)
{
    return idx < len ? data[idx] : dflt;
}

/* Wraps the input in a classic pcap file so the reader's success path is
 * reachable from any input, with a few deliberately broken variants. */
static void fuzz_pcap_synth(const uint8_t* data, size_t len)
{
    static uint8_t file[PCAP_FILE_CAP];
    uint8_t  sel    = pick(data, len, 0, 0x11u);
    int      be     = (sel & 0x01u) != 0;
    int      nano   = (sel & 0x02u) != 0;
    uint32_t magic  = nano ? RAWSOCK_PCAP_MAGIC_NS : RAWSOCK_PCAP_MAGIC_US;
    uint32_t snaplen = 65535u;
    unsigned records, i;
    size_t   off = 0;
    size_t   rec_cap = PCAP_REC_CAP;
    pw_t     w;

    if (sel & 0x04u)   /* an arbitrary snaplen: 0, huge or in between */
        snaplen = ((uint32_t)pick(data, len, 1, 0u) << 8) | pick(data, len, 2, 0x40u);

    pw_init(&w, file, sizeof file, be);
    pw_u32(&w, magic);
    pw_u16(&w, (uint16_t)((sel & 0x08u) ? pick(data, len, 3, 2u) : RAWSOCK_PCAP_VERSION_MAJOR));
    pw_u16(&w, 4u);
    pw_u32(&w, 0u);            /* thiszone */
    pw_u32(&w, 0u);            /* sigfigs  */
    pw_u32(&w, snaplen);
    pw_u32(&w, 1u);            /* LINKTYPE_ETHERNET */

    records = 1u + (unsigned)(pick(data, len, 4, 0u) % 3u);
    for (i = 0; i < records; i++) {
        uint8_t  corrupt = pick(data, len, 5u + i, 0u);
        size_t   rem     = off < len ? len - off : 0u;
        uint32_t incl    = (uint32_t)(rem < 512u ? rem : 512u);
        uint32_t orig;

        if (corrupt & 0x01u)      incl = 0xffffffffu;   /* above the hard cap   */
        else if (corrupt & 0x02u) incl += 1u;          /* above snaplen/orig   */
        orig = incl;
        if (corrupt & 0x04u)      orig = 0u;           /* incl_len > orig_len  */
        else if (corrupt & 0x08u) orig += 64u;         /* orig_len > incl_len  */

        pw_u32(&w, 1700000000u + i);
        pw_u32(&w, nano ? 123456789u : 123456u);
        pw_u32(&w, incl);
        pw_u32(&w, orig);

        if (rem && incl) {
            size_t n = incl <= rem ? incl : rem;
            if ((corrupt & 0x10u) && n > 1u) n /= 2u;  /* truncated payload   */
            pw_raw(&w, data + off, n);
            off += n;
        }
    }

    if (sel & 0x40u)   /* a smaller caller buffer: exercises ERR_TOO_BIG */
        rec_cap = (size_t)(pick(data, len, 9, 0u) % (PCAP_REC_CAP + 1u));

    fuzz_pcap_stream(file, w.n, rec_cap);
}

/* ───────────────  One fuzz iteration  ─────────────── */

/* Parsers are handed an exact-size heap copy so a sanitizer redzone catches
 * any read past `len`. */
static void fuzz_exact(const uint8_t* data, size_t len)
{
    uint8_t* copy = NULL;
    const uint8_t* buf = data;

    if (len) {
        copy = (uint8_t*)malloc(len);
        if (copy) { memcpy(copy, data, len); buf = copy; }
    }
    fuzz_packet_parsers(buf, len);
    fuzz_checksums(buf, len);
    fuzz_addresses(buf, len);
    free(copy);
}

/* ───────────────  Optional protocol parsers  ─────────────── */

static int name_terminated(const char* s, size_t cap)
{
    size_t i;
    for (i = 0; i < cap; i++) {
        if (s[i] == '\0') return 1;
    }
    return 0;
}

static int buffer_untouched(const char* s, size_t cap)
{
    size_t i;
    for (i = 0; i < cap; i++) {
        if ((unsigned char)s[i] != 0xA5u) return 0;
    }
    return 1;
}

static void fuzz_proto(const uint8_t* data, size_t len)
{
    rawsock_proto_err_t err;
    rawsock_proto_arp_t arp;
    rawsock_proto_icmp6_t icmp6;
    rawsock_proto_igmp_t igmp;
    rawsock_proto_dns_hdr_t hdr;
    rawsock_proto_dns_iter_t it;
    rawsock_proto_dns_q_t q;
    rawsock_proto_dns_rr_t rr;
    char name[RAWSOCK_PROTO_DNS_NAME_MAX + 1];
    char small[8];
    size_t next = 0;
    unsigned steps;
    int rc;

    if (!data) return;

    memset(&arp, 0xA5, sizeof arp);
    rc = rawsock_proto_arp_parse(data, len, &arp, &err);
    CONTRACT(rc == 0 || rc == -1, "proto arp: return value", data, len);
    if (rc == 0) {
        CONTRACT(arp.htype == 1u && arp.ptype == 0x0800u &&
                 arp.hlen == 6u && arp.plen == 4u,
                 "proto arp: accepted an unexpected field shape", data, len);
    }

    memset(&icmp6, 0xA5, sizeof icmp6);
    rc = rawsock_proto_icmp6_parse(data, len, &icmp6, &err);
    CONTRACT(rc == 0 || rc == -1, "proto icmp6: return value", data, len);
    if (rc == 0) {
        CONTRACT(len >= RAWSOCK_PROTO_ICMP6_LEN,
                 "proto icmp6: accepted a short buffer", data, len);
    }

    memset(&igmp, 0xA5, sizeof igmp);
    rc = rawsock_proto_igmp_parse(data, len, &igmp, &err);
    CONTRACT(rc == 0 || rc == -1, "proto igmp: return value", data, len);
    if (rc == 0) {
        CONTRACT(len >= RAWSOCK_PROTO_IGMP_LEN,
                 "proto igmp: accepted a short buffer", data, len);
        CONTRACT(igmp.version >= 1u && igmp.version <= 3u,
                 "proto igmp: version out of range", data, len);
        CONTRACT(igmp.has_group <= 1u,
                 "proto igmp: has_group out of range", data, len);
    }

    memset(&hdr, 0xA5, sizeof hdr);
    rc = rawsock_proto_dns_parse_header(data, len, &hdr, &err);
    CONTRACT(rc == 0 || rc == -1, "proto dns header: return value", data, len);
    if (rc == 0) {
        unsigned rebuilt;
        CONTRACT(hdr.qr <= 1u && hdr.aa <= 1u && hdr.tc <= 1u && hdr.rd <= 1u &&
                 hdr.ra <= 1u && hdr.z <= 1u && hdr.ad <= 1u && hdr.cd <= 1u &&
                 hdr.opcode <= 15u && hdr.rcode <= 15u,
                 "proto dns header: flag field out of range", data, len);
        rebuilt = ((unsigned)hdr.qr << 15) | ((unsigned)hdr.opcode << 11) |
                  ((unsigned)hdr.aa << 10) | ((unsigned)hdr.tc << 9) |
                  ((unsigned)hdr.rd << 8) | ((unsigned)hdr.ra << 7) |
                  ((unsigned)hdr.z << 6) | ((unsigned)hdr.ad << 5) |
                  ((unsigned)hdr.cd << 4) | (unsigned)hdr.rcode;
        CONTRACT(rebuilt == hdr.flags,
                 "proto dns header: flags do not match the split fields", data, len);
    }

    memset(name, 0xA5, sizeof name);
    rc = rawsock_proto_dns_read_name(data, len, 0u, name, sizeof name, &next, &err);
    CONTRACT(rc == 0 || rc == -1, "proto dns name: return value", data, len);
    if (rc == 0) {
        CONTRACT(name_terminated(name, sizeof name),
                 "proto dns name: output is not NUL-terminated", data, len);
        CONTRACT(next <= len,
                 "proto dns name: next offset past the message", data, len);
    } else {
        CONTRACT(buffer_untouched(name, sizeof name),
                 "proto dns name: output modified on failure", data, len);
    }

    memset(small, 0xA5, sizeof small);
    rc = rawsock_proto_dns_read_name(data, len, 0u, small, sizeof small, NULL, &err);
    CONTRACT(rc == 0 || rc == -1, "proto dns name (small): return value", data, len);
    if (rc == 0) {
        CONTRACT(name_terminated(small, sizeof small),
                 "proto dns name (small): output is not NUL-terminated", data, len);
    } else {
        CONTRACT(buffer_untouched(small, sizeof small),
                 "proto dns name (small): output modified on failure", data, len);
    }

    memset(&it, 0, sizeof it);
    rc = rawsock_proto_dns_iter_open(&it, data, len, &err);
    CONTRACT(rc == 0 || rc == -1, "proto dns walker: open return value", data, len);
    if (rc != 0) return;

    for (steps = 0; steps < 4096u && !rawsock_proto_dns_iter_done(&it); steps++) {
        unsigned before = (unsigned)(it.q_left + it.an_left + it.ns_left + it.ar_left);
        unsigned after;

        if (it.q_left) {
            memset(&q, 0xA5, sizeof q);
            rc = rawsock_proto_dns_iter_next_question(&it, &q, &err);
            CONTRACT(rc == 0 || rc == -1,
                     "proto dns walker: question return value", data, len);
            if (rc == 0) {
                CONTRACT(name_terminated(q.name, sizeof q.name),
                         "proto dns walker: question name is not NUL-terminated",
                         data, len);
            }
        } else {
            memset(&rr, 0xA5, sizeof rr);
            rc = rawsock_proto_dns_iter_next_rr(&it, &rr, &err);
            CONTRACT(rc == 0 || rc == -1,
                     "proto dns walker: record return value", data, len);
            if (rc == 0) {
                CONTRACT(name_terminated(rr.name, sizeof rr.name),
                         "proto dns walker: record name is not NUL-terminated",
                         data, len);
                CONTRACT(rr.rdata_off <= len &&
                         (size_t)rr.rdlength <= len - rr.rdata_off,
                         "proto dns walker: RDATA outside the message", data, len);
                CONTRACT(rr.rdata == (const unsigned char*)data + rr.rdata_off,
                         "proto dns walker: RDATA pointer is not message-relative",
                         data, len);
            }
        }

        after = (unsigned)(it.q_left + it.an_left + it.ns_left + it.ar_left);
        if (rc == 0) {
            CONTRACT(after + 1u == before,
                     "proto dns walker: a decoded entry did not advance", data, len);
        } else {
            break;   /* every failure ends the walk */
        }
    }
}

static void fuzz_one(const uint8_t* data, size_t len)
{
    fuzz_exact(data, len);
    fuzz_pcap_stream(data, len < PCAP_IN_MAX ? len : PCAP_IN_MAX, PCAP_REC_CAP);
    fuzz_pcap_synth(data, len);
    fuzz_proto(data, len);
}

/* NULL and zero-length arguments, which no input can reach on its own. */
static void fuzz_argument_edges(void)
{
    rawsock_ip4_t  ip4;
    rawsock_ip6_t  ip6;
    rawsock_tcp_t  tcp;
    rawsock_udp_t  udp;
    rawsock_icmp_t icmp;
    const void*    payload = NULL;
    size_t         payload_len = 0;
    uint8_t        bin[16];
    char           out[64];
    static const uint8_t zero[64] = { 0 };
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t    rec;
    int i;

    CONTRACT(rawsock_parse_ip4(NULL, RAWSOCK_IP4_HLEN, &ip4, &payload, &payload_len) < 0,
             "ip4: NULL data", NULL, 0);
    CONTRACT(rawsock_parse_ip4(zero, sizeof zero, NULL, &payload, &payload_len) < 0,
             "ip4: NULL out", NULL, 0);
    CONTRACT(rawsock_parse_ip4(zero, 0, &ip4, &payload, &payload_len) < 0,
             "ip4: empty buffer", NULL, 0);
    CONTRACT(rawsock_parse_ip6(NULL, RAWSOCK_IP6_HLEN, &ip6, &payload, &payload_len) < 0,
             "ip6: NULL data", NULL, 0);
    CONTRACT(rawsock_parse_ip6(zero, sizeof zero, NULL, &payload, &payload_len) < 0,
             "ip6: NULL out", NULL, 0);
#ifdef RAWSOCK_IP6_EXT_MAX
    CONTRACT(rawsock_parse_ip6_ext(NULL, RAWSOCK_IP6_HLEN, &ip6, NULL, &payload, &payload_len) < 0,
             "ip6_ext: NULL data", NULL, 0);
    CONTRACT(rawsock_parse_ip6_ext(zero, sizeof zero, &ip6, NULL, &payload, &payload_len) < 0,
             "ip6_ext: non-IPv6 version", NULL, 0);
#endif
    CONTRACT(rawsock_parse_tcp(NULL, RAWSOCK_TCP_HLEN, &tcp) < 0, "tcp: NULL data", NULL, 0);
    CONTRACT(rawsock_parse_tcp(zero, sizeof zero, NULL) < 0, "tcp: NULL out", NULL, 0);
    CONTRACT(rawsock_parse_udp(NULL, RAWSOCK_UDP_HLEN, &udp) < 0, "udp: NULL data", NULL, 0);
    CONTRACT(rawsock_parse_udp(zero, sizeof zero, NULL) < 0, "udp: NULL out", NULL, 0);
    CONTRACT(rawsock_parse_icmp(NULL, RAWSOCK_ICMP_HLEN, &icmp) < 0, "icmp: NULL data", NULL, 0);
    CONTRACT(rawsock_parse_icmp(zero, sizeof zero, NULL) < 0, "icmp: NULL out", NULL, 0);

    CONTRACT(rawsock_pton(NULL, AF_INET, bin, sizeof bin) < 0, "pton: NULL string", NULL, 0);
    CONTRACT(rawsock_pton("127.0.0.1", AF_INET, NULL, sizeof bin) < 0, "pton: NULL out", NULL, 0);
    CONTRACT(rawsock_ntop(NULL, AF_INET, out, sizeof out) < 0, "ntop: NULL address", NULL, 0);
    CONTRACT(rawsock_ntop(bin, AF_INET, NULL, sizeof out) < 0, "ntop: NULL string", NULL, 0);
    CONTRACT(rawsock_ntop(bin, AF_INET, out, 0) < 0, "ntop: zero length", NULL, 0);

    CONTRACT(rawsock_pcap_open(NULL, NULL) == RAWSOCK_PCAP_ERR_ARG, "pcap: NULL open", NULL, 0);
    CONTRACT(rawsock_pcap_next(NULL, g_rec_buf, sizeof g_rec_buf, &rec) == RAWSOCK_PCAP_ERR_ARG,
             "pcap: NULL reader", NULL, 0);
    memset(&r, 0, sizeof r);
    CONTRACT(rawsock_pcap_next(&r, g_rec_buf, sizeof g_rec_buf, &rec) == RAWSOCK_PCAP_ERR_STATE,
             "pcap: closed reader", NULL, 0);
    rawsock_pcap_close(NULL);
    CONTRACT(rawsock_pcap_ts_ns(NULL, NULL) == 0u, "pcap: NULL timestamp", NULL, 0);
    /* Every documented status, plus one that is not a status at all. */
    for (i = 0; i <= (int)RAWSOCK_PCAP_ERR_STATE + 1; i++)
        CONTRACT(rawsock_pcap_strerror((rawsock_pcap_status_t)i) != NULL,
                 "pcap: status string", NULL, 0);
}

/* ───────────────  libFuzzer entry  ─────────────── */

#ifdef RAWSOCK_LIBFUZZER

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_argument_edges();
    fuzz_one(data, size);
    return 0;
}

#else /* ───────────────  Deterministic driver  ─────────────── */

/* The corpus must reach the parsers' success paths, otherwise the loop below
 * would be vacuous. */
static void harness_selftest(void)
{
    rawsock_ip4_t  ip4;
    rawsock_ip6_t  ip6;
    rawsock_tcp_t  tcp;
    rawsock_udp_t  udp;
    rawsock_icmp_t icmp;
    const void*    payload = NULL;
    size_t         payload_len = 0;
    FILE*          fp;
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t    rec;

    CONTRACT(rawsock_parse_ip4(k_ip4_tcp, sizeof k_ip4_tcp, &ip4, &payload, &payload_len) == 0,
             "selftest: the IPv4 seed no longer parses", k_ip4_tcp, sizeof k_ip4_tcp);
    CONTRACT(rawsock_parse_tcp(payload, payload_len, &tcp) == 0,
             "selftest: the TCP seed no longer parses", k_ip4_tcp, sizeof k_ip4_tcp);
    CONTRACT(rawsock_parse_ip6(k_ip6_udp, sizeof k_ip6_udp, &ip6, &payload, &payload_len) == 0,
             "selftest: the IPv6 seed no longer parses", k_ip6_udp, sizeof k_ip6_udp);
    CONTRACT(rawsock_parse_udp(payload, payload_len, &udp) == 0,
             "selftest: the UDP seed no longer parses", k_ip6_udp, sizeof k_ip6_udp);
    CONTRACT(rawsock_parse_icmp(k_icmp, sizeof k_icmp, &icmp) == 0,
             "selftest: the ICMP seed no longer parses", k_icmp, sizeof k_icmp);

    fp = tmpfile();
    if (!fp) return;
    if (fwrite(k_pcap, 1, sizeof k_pcap, fp) != sizeof k_pcap || fflush(fp) != 0) {
        fclose(fp);
        return;
    }
    rewind(fp);
    CONTRACT(rawsock_pcap_open(&r, fp) == RAWSOCK_PCAP_OK,
             "selftest: the pcap seed no longer opens", k_pcap, sizeof k_pcap);
    CONTRACT(rawsock_pcap_next(&r, g_rec_buf, sizeof g_rec_buf, &rec) == RAWSOCK_PCAP_OK,
             "selftest: the pcap seed yields no record", k_pcap, sizeof k_pcap);
    CONTRACT(rec.incl_len == 8u && rec.orig_len == 8u,
             "selftest: unexpected record length", k_pcap, sizeof k_pcap);
    rawsock_pcap_close(&r);
    fclose(fp);

    /* The optional protocol parsers must reach their success paths too. */
    {
        static const uint8_t k_arp[RAWSOCK_PROTO_ARP_LEN] = {
            0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 192, 168, 1, 10,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 192, 168, 1, 1
        };
        static const uint8_t k_dns[16] = {
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        rawsock_proto_arp_t arp;
        rawsock_proto_dns_hdr_t hdr;
        rawsock_proto_err_t perr;

        CONTRACT(rawsock_proto_arp_parse(k_arp, sizeof k_arp, &arp, &perr) == 0,
                 "selftest: the ARP seed no longer parses", k_arp, sizeof k_arp);
        CONTRACT(rawsock_proto_dns_parse_header(k_dns, sizeof k_dns, &hdr, &perr) == 0,
                 "selftest: the DNS seed no longer parses", k_dns, sizeof k_dns);
    }
}

/* Random edits over a seed: bit flips, byte writes, truncation, extension and
 * splicing. Returns the new length. */
static size_t mutate(fuzz_rng_t* rng, uint8_t* buf, size_t len, size_t cap)
{
    unsigned ops = rng_below(rng, 4u);
    unsigned i;

    for (i = 0; i < ops && len; i++) {
        switch (rng_below(rng, 6u)) {
        case 0:   /* flip one bit */
            buf[rng_below(rng, (uint32_t)len)] ^= (uint8_t)(1u << rng_below(rng, 8u));
            break;
        case 1:   /* overwrite one byte */
            buf[rng_below(rng, (uint32_t)len)] = (uint8_t)rng_next(rng);
            break;
        case 2:   /* truncate */
            len = rng_below(rng, (uint32_t)len + 1u);
            break;
        case 3: { /* extend with random bytes */
            size_t add = rng_below(rng, 16u), j;
            if (add > cap - len) add = cap - len;
            for (j = 0; j < add; j++) buf[len + j] = (uint8_t)rng_next(rng);
            len += add;
            break;
        }
        case 4: { /* splice another seed in */
            const seed_t* o = &k_seeds[rng_below(rng, (uint32_t)SEED_COUNT)];
            size_t off = rng_below(rng, (uint32_t)len);
            size_t n   = o->n < len - off ? o->n : len - off;
            memcpy(buf + off, o->p, n);
            break;
        }
        default:  /* push a byte to a boundary value */
            buf[rng_below(rng, (uint32_t)len)] = rng_below(rng, 2u) ? 0x00u : 0xffu;
            break;
        }
    }
    return len;
}

int main(void)
{
    static uint8_t buf[FUZZ_MAX_LEN];
    fuzz_rng_t rng;
    uint64_t iters = RAWSOCK_FUZZ_ITERS;
    uint64_t seed  = RAWSOCK_FUZZ_SEED;
    uint64_t i;
    const char* env;

    env = getenv("RAWSOCK_FUZZ_ITERS");
    if (env && *env) {
        long long v = atoll(env);
        if (v > 0) iters = (uint64_t)v;
    }
    env = getenv("RAWSOCK_FUZZ_SEED");
    if (env && *env) seed = (uint64_t)strtoull(env, NULL, 0);

    harness_selftest();
    fuzz_argument_edges();

    rng_seed(&rng, seed);
    for (i = 0; i < iters; i++) {
        size_t len;
        if (rng_below(&rng, 4u) == 0u) {              /* pure random bytes */
            size_t j;
            len = rng_below(&rng, 256u);
            for (j = 0; j < len; j++) buf[j] = (uint8_t)rng_next(&rng);
        } else {                                      /* mutated corpus seed */
            const seed_t* s = &k_seeds[rng_below(&rng, (uint32_t)SEED_COUNT)];
            len = s->n < sizeof buf ? s->n : sizeof buf;
            memcpy(buf, s->p, len);
            len = mutate(&rng, buf, len, sizeof buf);
        }
        fuzz_one(buf, len);
    }

    printf("fuzz_parse: %llu iteration(s), seed=0x%llx, %lu contract violation(s)\n",
           (unsigned long long)iters, (unsigned long long)seed, g_violations);
    return g_violations ? 1 : 0;
}

#endif /* RAWSOCK_LIBFUZZER */
