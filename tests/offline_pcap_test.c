/**
 * @file offline_pcap_test.c
 * @brief Offline tests for rawsock_pcap.h — synthetic files via tmpfile().
 *
 * No network, no live capture, no privileges, no files left behind: every
 * fixture is written to an anonymous tmpfile() and read back through the
 * public reader API.
 *
 * Build & run:
 *   cc -std=c99 -Wall -Wextra -o offline_pcap_test tests/offline_pcap_test.c
 *   ./offline_pcap_test
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../rawsock_pcap.h"

static int g_failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            g_failures++;                                                    \
        }                                                                    \
    } while (0)

/* ───────────────  Synthetic pcap writer  ─────────────── */

#define BUF_CAP 512u

typedef struct {
    unsigned char b[BUF_CAP];
    size_t        n;
    int           be;   /* 1 = serialize big-endian, 0 = little-endian */
} pcap_w_t;

static void w_init(pcap_w_t* w, int be)
{
    memset(w, 0, sizeof(*w));
    w->be = be;
}

static void w_bytes(pcap_w_t* w, const void* p, size_t n)
{
    if (n > BUF_CAP || w->n > BUF_CAP - n) {
        fprintf(stderr, "test fixture overflow\n");
        exit(2);
    }
    if (n) memcpy(w->b + w->n, p, n);
    w->n += n;
}

static void w_u16(pcap_w_t* w, uint16_t v)
{
    unsigned char t[2];
    if (w->be) { t[0] = (unsigned char)(v >> 8); t[1] = (unsigned char)v; }
    else       { t[0] = (unsigned char)v;       t[1] = (unsigned char)(v >> 8); }
    w_bytes(w, t, sizeof t);
}

static void w_u32(pcap_w_t* w, uint32_t v)
{
    unsigned char t[4];
    if (w->be) {
        t[0] = (unsigned char)(v >> 24); t[1] = (unsigned char)(v >> 16);
        t[2] = (unsigned char)(v >> 8);  t[3] = (unsigned char)v;
    } else {
        t[0] = (unsigned char)v;         t[1] = (unsigned char)(v >> 8);
        t[2] = (unsigned char)(v >> 16); t[3] = (unsigned char)(v >> 24);
    }
    w_bytes(w, t, sizeof t);
}

static void w_global(pcap_w_t* w, uint32_t magic, uint16_t vmaj, uint16_t vmin,
                     uint32_t snaplen, uint32_t linktype)
{
    w_u32(w, magic);
    w_u16(w, vmaj);
    w_u16(w, vmin);
    w_u32(w, 0u);        /* thiszone */
    w_u32(w, 0u);        /* sigfigs  */
    w_u32(w, snaplen);
    w_u32(w, linktype);
}

/* Writes a record header plus `payload_len` bytes; payload_len may be smaller
 * than incl_len on purpose, to build a truncated record. */
static void w_record(pcap_w_t* w, uint32_t ts_sec, uint32_t ts_sub,
                     uint32_t incl_len, uint32_t orig_len,
                     const void* payload, size_t payload_len)
{
    w_u32(w, ts_sec);
    w_u32(w, ts_sub);
    w_u32(w, incl_len);
    w_u32(w, orig_len);
    if (payload_len) w_bytes(w, payload, payload_len);
}

static FILE* make_file(const pcap_w_t* w)
{
    FILE* fp = tmpfile();
    if (!fp) { perror("tmpfile"); exit(2); }
    if (w->n && fwrite(w->b, 1, w->n, fp) != w->n) { perror("fwrite"); exit(2); }
    if (fflush(fp) != 0) { perror("fflush"); exit(2); }
    rewind(fp);
    return fp;
}

static int host_is_big_endian(void)
{
    uint32_t v = 1u;
    unsigned char c;
    memcpy(&c, &v, 1);
    return c == 0;
}

/* ───────────────  Known-good records  ─────────────── */

static void test_roundtrip(int be, int nano)
{
    static const unsigned char p1[4] = { 0xde, 0xad, 0xbe, 0xef };
    static const unsigned char p2[3] = { 0x01, 0x02, 0x03 };
    const uint32_t magic = nano ? RAWSOCK_PCAP_MAGIC_NS : RAWSOCK_PCAP_MAGIC_US;
    const uint32_t sub1  = nano ? 123456789u : 123456u;
    pcap_w_t w;
    FILE* fp;
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t rec;
    unsigned char buf[32];
    uint64_t expect_ns;

    w_init(&w, be);
    w_global(&w, magic, 2u, 4u, 65535u, 1u /* LINKTYPE_ETHERNET */);
    w_record(&w, 1700000000u, sub1, (uint32_t)sizeof p1, 64u, p1, sizeof p1);
    w_record(&w, 1700000001u, 0u, (uint32_t)sizeof p2, (uint32_t)sizeof p2,
             p2, sizeof p2);

    fp = make_file(&w);
    CHECK(rawsock_pcap_open(&r, fp) == RAWSOCK_PCAP_OK);
    CHECK(r.fp == fp);
    CHECK(r.swapped == (be != host_is_big_endian()));
    CHECK(r.nano == nano);
    CHECK(r.version_major == 2u && r.version_minor == 4u);
    CHECK(r.snaplen == 65535u);
    CHECK(r.linktype == 1u);
    CHECK(r.thiszone == 0 && r.sigfigs == 0u);
    CHECK(r.eof == 0 && r.failed == 0 && r.status == RAWSOCK_PCAP_OK);

    memset(buf, 0xA5, sizeof buf);
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_OK);
    CHECK(rec.ts_sec == 1700000000u);
    CHECK(rec.ts_subsec == sub1);
    CHECK(rec.incl_len == 4u && rec.orig_len == 64u);
    CHECK(rec.data == (const void*)buf);
    CHECK(memcmp(buf, p1, sizeof p1) == 0);
    CHECK(buf[4] == 0xA5 && buf[sizeof buf - 1] == 0xA5);   /* no overrun */

    expect_ns = 1700000000ull * 1000000000ull +
                (nano ? 123456789ull : 123456000ull);
    CHECK(rawsock_pcap_ts_ns(&r, &rec) == expect_ns);

    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_OK);
    CHECK(rec.ts_sec == 1700000001u && rec.ts_subsec == 0u);
    CHECK(rec.incl_len == 3u && rec.orig_len == 3u);
    CHECK(memcmp(buf, p2, sizeof p2) == 0);

    /* Clean EOF at a record boundary, and EOF is sticky. */
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_EOF);
    CHECK(r.eof == 1 && r.failed == 0);
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_EOF);

    rawsock_pcap_close(&r);
    CHECK(r.fp == NULL && r.snaplen == 0u && r.eof == 0 && r.failed == 0);
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_ERR_STATE);
    fclose(fp);
}

static void test_all_variants(void)
{
    test_roundtrip(0, 0);   /* little-endian, microseconds */
    test_roundtrip(1, 0);   /* big-endian,    microseconds */
    test_roundtrip(0, 1);   /* little-endian, nanoseconds  */
    test_roundtrip(1, 1);   /* big-endian,    nanoseconds  */
}

static void test_empty_record_and_exact_fit(void)
{
    static const unsigned char payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    pcap_w_t w;
    FILE* fp;
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t rec;
    unsigned char buf[8];

    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 8u, 1u);
    w_record(&w, 1u, 2u, 0u, 0u, NULL, 0u);            /* zero-length record */
    w_record(&w, 3u, 4u, 8u, 8u, payload, sizeof payload); /* incl_len == snaplen */

    fp = make_file(&w);
    CHECK(rawsock_pcap_open(&r, fp) == RAWSOCK_PCAP_OK);

    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_OK);
    CHECK(rec.ts_sec == 1u && rec.ts_subsec == 2u);
    CHECK(rec.incl_len == 0u && rec.orig_len == 0u);
    CHECK(rec.data == (const void*)buf);

    /* Buffer exactly the size of the record: accepted, nothing truncated. */
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_OK);
    CHECK(rec.incl_len == 8u && rec.orig_len == 8u);
    CHECK(memcmp(buf, payload, sizeof payload) == 0);

    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_EOF);
    rawsock_pcap_close(&r);
    fclose(fp);
}

/* ───────────────  Invalid files  ─────────────── */

static void expect_open_status(const pcap_w_t* w, rawsock_pcap_status_t expect)
{
    FILE* fp = make_file(w);
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t rec;
    unsigned char buf[8];

    CHECK(rawsock_pcap_open(&r, fp) == expect);
    CHECK(r.fp == NULL);              /* failed open leaves the reader closed */
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_ERR_STATE);
    fclose(fp);
}

static void test_invalid_global_headers(void)
{
    pcap_w_t w;

    w_init(&w, 0);                                        /* empty file */
    expect_open_status(&w, RAWSOCK_PCAP_ERR_TRUNC);

    w_init(&w, 0);                                        /* 3 bytes only */
    w_u32(&w, RAWSOCK_PCAP_MAGIC_US);
    w.n = 3u;
    expect_open_status(&w, RAWSOCK_PCAP_ERR_TRUNC);

    w_init(&w, 0);                                        /* header cut short */
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 65535u, 1u);
    w.n = 12u;
    expect_open_status(&w, RAWSOCK_PCAP_ERR_TRUNC);

    w_init(&w, 0);                                        /* pcapng magic */
    w_u32(&w, 0x0a0d0d0au);
    expect_open_status(&w, RAWSOCK_PCAP_ERR_MAGIC);

    w_init(&w, 0);                                        /* short, bad magic */
    w_u32(&w, 0x0a0d0d0au);
    w.n = 6u;
    expect_open_status(&w, RAWSOCK_PCAP_ERR_MAGIC);

    w_init(&w, 0);                                        /* modified pcap */
    w_global(&w, 0xa1b2cd34u, 2u, 4u, 65535u, 1u);
    expect_open_status(&w, RAWSOCK_PCAP_ERR_MAGIC);

    w_init(&w, 1);                                        /* unsupported major */
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 3u, 4u, 65535u, 1u);
    expect_open_status(&w, RAWSOCK_PCAP_ERR_VERSION);

    w_init(&w, 0);                                        /* snaplen == 0 */
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 0u, 1u);
    expect_open_status(&w, RAWSOCK_PCAP_ERR_HDR);

    w_init(&w, 0);                                        /* snaplen too big */
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u,
             RAWSOCK_PCAP_MAX_SNAPLEN + 1u, 1u);
    expect_open_status(&w, RAWSOCK_PCAP_ERR_TOO_BIG);
}

/* Reads the first record of `w` with a 64-byte caller buffer of `buf_len`
 * usable bytes and expects `expect`; also checks the failure is sticky. */
static void expect_record_status(const pcap_w_t* w, size_t buf_len,
                                 rawsock_pcap_status_t expect)
{
    FILE* fp = make_file(w);
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t rec, before;
    unsigned char buf[64];

    CHECK(rawsock_pcap_open(&r, fp) == RAWSOCK_PCAP_OK);
    memset(&rec, 0x5A, sizeof rec);
    memset(&before, 0x5A, sizeof before);

    CHECK(rawsock_pcap_next(&r, buf, buf_len, &rec) == expect);
    CHECK(r.failed == 1);
    CHECK(memcmp(&rec, &before, sizeof rec) == 0);  /* *rec untouched on error */
    CHECK(rawsock_pcap_next(&r, buf, buf_len, &rec) == RAWSOCK_PCAP_ERR_STATE);
    fclose(fp);
}

static void test_invalid_records(void)
{
    static const unsigned char payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    pcap_w_t w;

    /* Record header cut in half. */
    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 65535u, 1u);
    w_record(&w, 1u, 2u, 8u, 8u, NULL, 0u);
    w.n -= 8u;                                  /* keep only 8 of 16 hdr bytes */
    expect_record_status(&w, 64u, RAWSOCK_PCAP_ERR_TRUNC);

    /* Payload shorter than incl_len. */
    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 65535u, 1u);
    w_record(&w, 1u, 2u, 8u, 8u, payload, 4u);
    expect_record_status(&w, 64u, RAWSOCK_PCAP_ERR_TRUNC);

    /* incl_len above the file's snaplen. */
    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 64u, 1u);
    w_record(&w, 1u, 2u, 65u, 65u, NULL, 0u);
    expect_record_status(&w, 64u, RAWSOCK_PCAP_ERR_RECORD);

    /* incl_len above orig_len. */
    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 65535u, 1u);
    w_record(&w, 1u, 2u, 8u, 4u, payload, sizeof payload);
    expect_record_status(&w, 64u, RAWSOCK_PCAP_ERR_RECORD);

    /* incl_len above the hard cap. */
    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 65535u, 1u);
    w_record(&w, 1u, 2u, 0xffffffffu, 0xffffffffu, NULL, 0u);
    expect_record_status(&w, 64u, RAWSOCK_PCAP_ERR_TOO_BIG);

    /* Record larger than the caller's buffer. */
    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 65535u, 1u);
    w_record(&w, 1u, 2u, 8u, 8u, payload, sizeof payload);
    expect_record_status(&w, 4u, RAWSOCK_PCAP_ERR_TOO_BIG);
}

/* ───────────────  Arguments, ownership, helpers  ─────────────── */

static void test_arguments_and_ownership(void)
{
    pcap_w_t w;
    FILE* fp;
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t rec;
    unsigned char buf[8];

    w_init(&w, 0);
    w_global(&w, RAWSOCK_PCAP_MAGIC_US, 2u, 4u, 65535u, 1u);
    w_record(&w, 1u, 2u, 2u, 2u, "ab", 2u);
    fp = make_file(&w);

    CHECK(rawsock_pcap_open(NULL, fp) == RAWSOCK_PCAP_ERR_ARG);
    CHECK(rawsock_pcap_open(&r, NULL) == RAWSOCK_PCAP_ERR_ARG);
    CHECK(rawsock_pcap_open(&r, fp) == RAWSOCK_PCAP_OK);

    CHECK(rawsock_pcap_next(NULL, buf, sizeof buf, &rec) == RAWSOCK_PCAP_ERR_ARG);
    CHECK(rawsock_pcap_next(&r, NULL, sizeof buf, &rec) == RAWSOCK_PCAP_ERR_ARG);
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, NULL) == RAWSOCK_PCAP_ERR_ARG);

    /* Argument errors must not poison the reader. */
    CHECK(rawsock_pcap_next(&r, buf, sizeof buf, &rec) == RAWSOCK_PCAP_OK);
    CHECK(rec.incl_len == 2u && rec.orig_len == 2u);
    CHECK(memcmp(buf, "ab", 2u) == 0);

    /* close() must leave the caller's FILE* open and usable. */
    rawsock_pcap_close(&r);
    CHECK(r.fp == NULL);
    rewind(fp);
    CHECK(fgetc(fp) == (int)w.b[0]);
    fclose(fp);
}

static void test_timestamp_helper(void)
{
    rawsock_pcap_reader_t r;
    rawsock_pcap_rec_t rec;

    memset(&r, 0, sizeof r);
    memset(&rec, 0, sizeof rec);

    r.nano = 0;
    rec.ts_sec = 2u;
    rec.ts_subsec = 500u;                        /* 500 microseconds */
    CHECK(rawsock_pcap_ts_ns(&r, &rec) == 2000500000ull);

    r.nano = 1;
    rec.ts_subsec = 500u;                        /* 500 nanoseconds */
    CHECK(rawsock_pcap_ts_ns(&r, &rec) == 2000000500ull);

    rec.ts_sec = ~(uint64_t)0;                   /* saturates, no wrap */
    rec.ts_subsec = 0u;
    CHECK(rawsock_pcap_ts_ns(&r, &rec) == ~(uint64_t)0);

    CHECK(rawsock_pcap_ts_ns(NULL, &rec) == 0u);
    CHECK(rawsock_pcap_ts_ns(&r, NULL) == 0u);
}

static void test_status_strings(void)
{
    CHECK(strcmp(rawsock_pcap_strerror(RAWSOCK_PCAP_OK), "Success") == 0);
    CHECK(rawsock_pcap_strerror(RAWSOCK_PCAP_EOF) != NULL);
    CHECK(rawsock_pcap_strerror(RAWSOCK_PCAP_ERR_TOO_BIG) != NULL);
    CHECK(rawsock_pcap_strerror((rawsock_pcap_status_t)999) != NULL);
}

int main(void)
{
    test_all_variants();
    test_empty_record_and_exact_fit();
    test_invalid_global_headers();
    test_invalid_records();
    test_arguments_and_ownership();
    test_timestamp_helper();
    test_status_strings();

    if (g_failures) {
        fprintf(stderr, "offline_pcap_test: %d check(s) failed\n", g_failures);
        return 1;
    }
    puts("offline_pcap_test: all checks passed");
    return 0;
}
