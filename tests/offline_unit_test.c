#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#define RAWSOCK_IMPLEMENTATION
#include "../rawsock.h"

static void test_invalid_open_sets_global_error(void) {
    rawsock_cfg_t cfg = RAWSOCK_CFG_DEFAULT;
    cfg.af = -1;

    rawsock_t* sock = rawsock_open(&cfg);
    assert(sock == NULL);
    assert(rawsock_last_err(NULL) == RSE_INVAL);
    assert(rawsock_last_errno(NULL) == EINVAL);
}

static int timeout_enabled(int fd, int option) {
    struct timeval tv = {0, 0};
    socklen_t len = sizeof(tv);
    assert(getsockopt(fd, SOL_SOCKET, option, &tv, &len) == 0);
    return tv.tv_sec != 0 || tv.tv_usec != 0;
}

static void test_timeout_updates(void) {
    assert(rawsock_set_timeout(NULL, 0, 0) == -1);
    assert(rawsock_last_err(NULL) == RSE_INVAL);
    assert(rawsock_last_errno(NULL) == EINVAL);
    rawsock_t s = {0};
    s.fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s.fd >= 0);
    assert(rawsock_set_timeout(&s, 1000, 1000) == 0);
    assert(timeout_enabled(s.fd, SO_RCVTIMEO));
    assert(timeout_enabled(s.fd, SO_SNDTIMEO));
    assert(rawsock_set_timeout(&s, 0, -1) == 0);
    assert(!timeout_enabled(s.fd, SO_RCVTIMEO));
    assert(timeout_enabled(s.fd, SO_SNDTIMEO));
    assert(rawsock_set_timeout(&s, -1, 0) == 0);
    assert(!timeout_enabled(s.fd, SO_SNDTIMEO));
    close(s.fd);
    s.fd = -1;
    assert(rawsock_set_timeout(&s, 1, -1) == -1);
    assert(rawsock_last_err(&s) == RSE_SYS);
    assert(rawsock_last_errno(&s) == EBADF);
}

static void test_addr_helpers(void) {
    uint8_t v4[4];
    uint8_t v6[16];
    uint8_t v6_roundtrip[16];
    char out4[46];
    char out6[46];

    assert(rawsock_pton("127.0.0.1", AF_INET, v4, sizeof(v4)) == 0);
    assert(rawsock_ntop(v4, AF_INET, out4, sizeof(out4)) == 0);
    assert(strcmp(out4, "127.0.0.1") == 0);

    assert(rawsock_pton("2001:db8::1", AF_INET6, v6, sizeof(v6)) == 0);
    assert(rawsock_ntop(v6, AF_INET6, out6, sizeof(out6)) == 0);
    assert(rawsock_pton(out6, AF_INET6, v6_roundtrip, sizeof(v6_roundtrip)) == 0);
    assert(memcmp(v6, v6_roundtrip, sizeof(v6)) == 0);
}

/* Reproducible address round trips, including compressed runs of IPv6 zeros. */
static void test_address_roundtrips(void) {
    uint32_t seed = 42;
    uint8_t original[16], restored[16];
    char text[INET6_ADDRSTRLEN];
    for (unsigned i = 0; i < 1024; ++i) {
        const int family = (i % 2) ? AF_INET6 : AF_INET;
        const size_t width = family == AF_INET6 ? 16 : 4;
        for (size_t j = 0; j < width; ++j) {
            seed = seed * 1664525u + 1013904223u;
            original[j] = (uint8_t)(seed >> 24);
        }
        if (family == AF_INET6) memset(original, 0, 2 * ((i / 2) % 9));
        assert(rawsock_ntop(original, family, text, sizeof text) == 0);
        assert(rawsock_pton(text, family, restored, width) == 0);
        assert(memcmp(original, restored, width) == 0);
    }
}

static void test_parse_ip4_and_l4(void) {
    static const uint8_t pkt[40] = {
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00, 192, 168, 1, 10,
        8, 8, 8, 8,
        0x30, 0x39, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x20, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    static const uint8_t udp[8] = {0x1f, 0x90, 0x00, 0x35, 0x00, 0x08, 0x12, 0x34};
    static const uint8_t icmp[8] = {8, 0, 0xaa, 0x55, 0x12, 0x34, 0x00, 0x01};

    rawsock_ip4_t ip4;
    rawsock_tcp_t tcp;
    rawsock_udp_t udph;
    rawsock_icmp_t icmph;
    const void* payload = NULL;
    size_t payload_len = 0;

    assert(rawsock_parse_ip4(pkt, sizeof(pkt), &ip4, &payload, &payload_len) == 0);
    assert(ip4.version == 4);
    assert(ip4.ihl == 20);
    assert(ip4.tot_len == 40);
    assert(ip4.proto == IPPROTO_TCP);
    assert(payload_len == 20);

    assert(rawsock_parse_tcp(payload, payload_len, &tcp) == 0);
    assert(tcp.src_port == 12345);
    assert(tcp.dst_port == 443);
    assert(tcp.seq == 1);
    assert(tcp.doff == 20);

    assert(rawsock_parse_udp(udp, sizeof(udp), &udph) == 0);
    assert(udph.src_port == 8080);
    assert(udph.dst_port == 53);
    assert(udph.len == 8);

    assert(rawsock_parse_icmp(icmp, sizeof(icmp), &icmph) == 0);
    assert(icmph.type == 8);
    assert(icmph.code == 0);
    assert(icmph.id == 0x1234);
    assert(icmph.seq == 1);
}

static void test_checksums(void) {
    static const uint8_t data[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    uint16_t csum = rawsock_cksum(data, sizeof(data));
    assert(csum == 0x220d);

    uint8_t src[4] = {192, 168, 1, 10};
    uint8_t dst[4] = {8, 8, 8, 8};
    uint16_t pseudo = rawsock_cksum_pseudo(src, dst, 4, IPPROTO_UDP, data, sizeof(data));
    assert(pseudo == 0x5031);
    assert(rawsock_cksum_pseudo(src, dst, 3, IPPROTO_UDP, data, sizeof(data)) == 0);
}

static void test_parse_ip6(void) {
    // IPv6 packet: 2001:db8::1 -> 2001:db8::2, next header = TCP (6)
    static const uint8_t pkt[] = {
        0x60, 0x00, 0x00, 0x00,  // version(6) + traffic class + flow label
        0x00, 0x28,               // payload length = 40
        0x06,                     // next header = TCP
        0x40,                     // hop limit = 64
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,  // src: 2001:db8::1
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02   // dst: 2001:db8::2
    };

    rawsock_ip6_t ip6;
    const void* l4 = NULL;
    size_t l4_len = 0;

    assert(rawsock_parse_ip6(pkt, sizeof(pkt), &ip6, &l4, &l4_len) == 0);
    assert(ip6.payload_len == 40);
    assert(ip6.next_header == 6);  // TCP
    assert(ip6.hop_limit == 64);
    assert(memcmp(ip6.src, "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 16) == 0);
    assert(memcmp(ip6.dst, "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02", 16) == 0);
    // The declared payload differs from the bytes actually available.
    assert(l4 == pkt + sizeof(pkt) && l4_len == 0);
    uint8_t complete[RAWSOCK_IP6_HLEN + 40] = {0};
    memcpy(complete, pkt, sizeof(pkt));
    assert(rawsock_parse_ip6(complete, sizeof(complete), &ip6, NULL, &l4_len) == 0);
    assert(l4_len == 40);
    assert(rawsock_parse_ip6(complete, sizeof(complete), &ip6, &l4, NULL) == 0);
    assert(l4 == complete + RAWSOCK_IP6_HLEN);
}

static void test_parse_truncated_headers(void) {
    static const uint8_t short_ip4[] = {0x45, 0x00, 0x00, 0x14};  // only 4 bytes
    rawsock_ip4_t ip4;
    assert(rawsock_parse_ip4(short_ip4, sizeof(short_ip4), &ip4, NULL, NULL) < 0);

    static const uint8_t short_tcp[] = {0x30, 0x39, 0x01};  // only 3 bytes
    rawsock_tcp_t tcp;
    assert(rawsock_parse_tcp(short_tcp, sizeof(short_tcp), &tcp) < 0);

    static const uint8_t short_udp[] = {0x1f, 0x90, 0x00};  // only 3 bytes
    rawsock_udp_t udp;
    assert(rawsock_parse_udp(short_udp, sizeof(short_udp), &udp) < 0);

    static const uint8_t short_icmp[] = {0x08, 0x00};  // only 2 bytes
    rawsock_icmp_t icmp;
    assert(rawsock_parse_icmp(short_icmp, sizeof(short_icmp), &icmp) < 0);
}

static void test_parse_ip6_truncated(void) {
    static const uint8_t short_ip6[] = {0x60, 0x00, 0x00};  // only 3 bytes
    rawsock_ip6_t ip6;
    assert(rawsock_parse_ip6(short_ip6, sizeof(short_ip6), &ip6, NULL, NULL) < 0);
}

static void test_cksum_edge_cases(void) {
    // Empty data
    uint16_t csum_empty = rawsock_cksum(NULL, 0);
    assert(csum_empty == 0xffff);

    // A NULL buffer with a non-zero length is rejected without dereferencing.
    assert(rawsock_cksum(NULL, 3) == 0);

    // Single byte
    static const uint8_t single[] = {0x01};
    uint16_t csum_single = rawsock_cksum(single, sizeof(single));
    assert(csum_single == 0xfeff);

    // Odd length (3 bytes)
    static const uint8_t triple[] = {0x01, 0x02, 0x03};
    uint16_t csum_triple = rawsock_cksum(triple, sizeof(triple));
    assert(csum_triple == 0xfbfd);

    // Pseudo header with IPv6 addresses
    static const uint8_t src6[16] = {0};
    static const uint8_t dst6[16] = {0};
    uint16_t pseudo6 = rawsock_cksum_pseudo(src6, dst6, 16, IPPROTO_TCP, src6, 16);
    assert(pseudo6 == 0xffe9);
}

static void test_pton_invalid(void) {
    uint8_t v4[4];
    // Invalid IPv4
    assert(rawsock_pton("not.an.ip.address", AF_INET, v4, sizeof(v4)) < 0);
    // Buffer too small
    assert(rawsock_pton("127.0.0.1", AF_INET, v4, 2) < 0);
    // Invalid family
    assert(rawsock_pton("127.0.0.1", AF_UNSPEC, v4, sizeof(v4)) < 0);
}

/* ─── IPv6 extension-header chain ─────────────────────────────────────────── */

#define TEST_PKT_CAP 512

/* 2001:db8::1 -> 2001:db8::2, hop limit 64. Payload length is patched later. */
static void ip6_base_header(uint8_t* p, uint8_t next_header) {
    memset(p, 0, RAWSOCK_IP6_HLEN);
    p[0] = 0x60;  // version 6, no traffic class / flow label
    p[6] = next_header;
    p[7] = 64;
    p[8] = 0x20; p[9] = 0x01; p[10] = 0x0d; p[11] = 0xb8; p[23] = 0x01;
    p[24] = 0x20; p[25] = 0x01; p[26] = 0x0d; p[27] = 0xb8; p[39] = 0x02;
}

static void ip6_set_payload_len(uint8_t* p, size_t total) {
    size_t payload_len = total - RAWSOCK_IP6_HLEN;
    p[4] = (uint8_t)(payload_len >> 8);
    p[5] = (uint8_t)(payload_len & 0xff);
}

/* Options-style extension header (Hop-by-Hop / Routing / Destination Options):
 * size is (hdr_ext_len + 1) * 8 bytes. */
static size_t ext_opts(uint8_t* p, uint8_t next_header, uint8_t hdr_ext_len) {
    size_t size = ((size_t)hdr_ext_len + 1u) * 8u;
    memset(p, 0, size);
    p[0] = next_header;
    p[1] = hdr_ext_len;
    return size;
}

/* Authentication Header: size is (len_field + 2) * 4 bytes. */
static size_t ext_ah(uint8_t* p, uint8_t next_header, uint8_t len_field) {
    size_t size = ((size_t)len_field + 2u) * 4u;
    memset(p, 0, size);
    p[0] = next_header;
    p[1] = len_field;
    return size;
}

/* Fixed 8-byte Fragment header; frag_field is bytes 2..3 verbatim
 * (fragment offset in the top 13 bits, then reserved + more-fragments). */
static size_t ext_fragment(uint8_t* p, uint8_t next_header, uint16_t frag_field) {
    memset(p, 0, 8);
    p[0] = next_header;
    p[2] = (uint8_t)(frag_field >> 8);
    p[3] = (uint8_t)(frag_field & 0xff);
    return 8;
}

static size_t l4_tcp(uint8_t* p, uint16_t src_port, uint16_t dst_port) {
    memset(p, 0, RAWSOCK_TCP_HLEN);
    p[0] = (uint8_t)(src_port >> 8); p[1] = (uint8_t)(src_port & 0xff);
    p[2] = (uint8_t)(dst_port >> 8); p[3] = (uint8_t)(dst_port & 0xff);
    p[4] = 0x00; p[5] = 0x00; p[6] = 0x00; p[7] = 0x01;  // seq = 1
    p[12] = 0x50;  // data offset = 20 bytes
    p[13] = 0x02;  // SYN
    return RAWSOCK_TCP_HLEN;
}

static size_t l4_udp(uint8_t* p, uint16_t src_port, uint16_t dst_port) {
    memset(p, 0, RAWSOCK_UDP_HLEN);
    p[0] = (uint8_t)(src_port >> 8); p[1] = (uint8_t)(src_port & 0xff);
    p[2] = (uint8_t)(dst_port >> 8); p[3] = (uint8_t)(dst_port & 0xff);
    p[4] = 0x00; p[5] = 0x08;  // length = 8
    return RAWSOCK_UDP_HLEN;
}

/* `count` Destination Options headers chained in front of a TCP header. */
static size_t ip6_ext_chain(uint8_t* pkt, unsigned count, uint8_t upper) {
    size_t off = RAWSOCK_IP6_HLEN;
    unsigned i;
    ip6_base_header(pkt, count ? RAWSOCK_IP6_EXT_DSTOPTS : upper);
    for (i = 0; i < count; ++i) {
        uint8_t next = (i + 1 == count) ? upper : RAWSOCK_IP6_EXT_DSTOPTS;
        off += ext_opts(pkt + off, next, 1);  // 16 bytes each
    }
    off += l4_tcp(pkt + off, 1234, 5678);
    ip6_set_payload_len(pkt, off);
    return off;
}

/* Valid packet carrying Hop-by-Hop -> Routing -> Destination Options -> TCP. */
static void test_ip6_ext_valid_chain(void) {
    uint8_t pkt[TEST_PKT_CAP];
    size_t off = RAWSOCK_IP6_HLEN;
    size_t total;
    rawsock_ip6_t ip6, ip6_ref;
    rawsock_tcp_t tcp;
    uint8_t proto = 0;
    const void* payload = NULL;
    size_t payload_len = 0;

    ip6_base_header(pkt, RAWSOCK_IP6_EXT_HOPBYHOP);
    off += ext_opts(pkt + off, RAWSOCK_IP6_EXT_ROUTING, 1);   // Hop-by-Hop, 16 bytes
    off += ext_opts(pkt + off, RAWSOCK_IP6_EXT_DSTOPTS, 1);   // Routing, 16 bytes
    off += ext_opts(pkt + off, IPPROTO_TCP, 1);               // Destination Options
    off += l4_tcp(pkt + off, 12345, 443);
    total = off;
    ip6_set_payload_len(pkt, total);

    assert(rawsock_parse_ip6_ext(pkt, total, &ip6, &proto, &payload, &payload_len) == 0);
    assert(proto == IPPROTO_TCP);
    assert(payload == pkt + RAWSOCK_IP6_HLEN + 48);
    assert(payload_len == RAWSOCK_TCP_HLEN);
    assert(ip6.next_header == RAWSOCK_IP6_EXT_HOPBYHOP);
    assert(ip6.hop_limit == 64);
    assert(ip6.payload_len == total - RAWSOCK_IP6_HLEN);

    assert(rawsock_parse_tcp(payload, payload_len, &tcp) == 0);
    assert(tcp.src_port == 12345);
    assert(tcp.dst_port == 443);
    assert(tcp.doff == 20);

    /* The base header matches what rawsock_parse_ip6() reports. */
    assert(rawsock_parse_ip6(pkt, total, &ip6_ref, NULL, NULL) == 0);
    assert(ip6_ref.next_header == ip6.next_header);
    assert(ip6_ref.payload_len == ip6.payload_len);
    assert(memcmp(ip6_ref.src, ip6.src, sizeof(ip6.src)) == 0);
    assert(memcmp(ip6_ref.dst, ip6.dst, sizeof(ip6.dst)) == 0);

    /* Every output is optional. */
    assert(rawsock_parse_ip6_ext(pkt, total, NULL, NULL, NULL, NULL) == 0);
}

/* Authentication and Fragment headers are skipped too; only a first fragment
 * carries an upper-layer header, so that is the only one accepted. */
static void test_ip6_ext_ah_and_fragment(void) {
    uint8_t pkt[TEST_PKT_CAP];
    size_t off = RAWSOCK_IP6_HLEN;
    size_t total;
    rawsock_udp_t udp;
    uint8_t proto = 0;
    const void* payload = NULL;
    size_t payload_len = 0;

    ip6_base_header(pkt, RAWSOCK_IP6_EXT_HOPBYHOP);
    off += ext_opts(pkt + off, RAWSOCK_IP6_EXT_AH, 1);        // 16 bytes
    off += ext_ah(pkt + off, RAWSOCK_IP6_EXT_FRAGMENT, 1);    // (1 + 2) * 4 = 12
    off += ext_fragment(pkt + off, IPPROTO_UDP, 0x0001);      // first fragment, M set
    off += l4_udp(pkt + off, 8080, 53);
    total = off;
    ip6_set_payload_len(pkt, total);

    assert(rawsock_parse_ip6_ext(pkt, total, NULL, &proto, &payload, &payload_len) == 0);
    assert(proto == IPPROTO_UDP);
    assert(payload == pkt + RAWSOCK_IP6_HLEN + 16 + 12 + 8);
    assert(payload_len == RAWSOCK_UDP_HLEN);
    assert(rawsock_parse_udp(payload, payload_len, &udp) == 0);
    assert(udp.src_port == 8080);
    assert(udp.dst_port == 53);

    /* A later fragment holds no upper-layer header: refused, not mis-parsed. */
    off = RAWSOCK_IP6_HLEN;
    ip6_base_header(pkt, RAWSOCK_IP6_EXT_FRAGMENT);
    off += ext_fragment(pkt + off, IPPROTO_UDP, 0x0008);      // offset = 1
    off += l4_udp(pkt + off, 8080, 53);
    ip6_set_payload_len(pkt, off);
    assert(rawsock_parse_ip6_ext(pkt, off, NULL, &proto, &payload, &payload_len) == -1);
}

/* No extension headers: the walker agrees with rawsock_parse_ip6(). */
static void test_ip6_ext_no_ext_headers(void) {
    static const uint8_t protos[] = {IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6, 59};
    size_t i;

    for (i = 0; i < sizeof(protos); ++i) {
        uint8_t pkt[TEST_PKT_CAP];
        size_t total;
        rawsock_ip6_t ip6, ip6_ref;
        const void* ref = NULL;
        size_t ref_len = 0;
        uint8_t proto = 0;
        const void* payload = NULL;
        size_t payload_len = 0;

        ip6_base_header(pkt, protos[i]);
        total = RAWSOCK_IP6_HLEN + l4_tcp(pkt + RAWSOCK_IP6_HLEN, 1000, 2000);
        ip6_set_payload_len(pkt, total);

        assert(rawsock_parse_ip6(pkt, total, &ip6_ref, &ref, &ref_len) == 0);
        assert(rawsock_parse_ip6_ext(pkt, total, &ip6, &proto, &payload, &payload_len) == 0);
        assert(proto == ip6_ref.next_header);
        assert(payload == ref);
        assert(payload_len == ref_len);
        assert(ip6.next_header == ip6_ref.next_header);
        assert(ip6.payload_len == ip6_ref.payload_len);
    }
}

/* A chain longer than RAWSOCK_IP6_EXT_MAX is refused; the boundary itself is
 * still walked. */
static void test_ip6_ext_chain_too_long(void) {
    uint8_t pkt[TEST_PKT_CAP];
    uint8_t proto = 0;
    const void* payload = NULL;
    size_t payload_len = 0;
    size_t total;

    total = ip6_ext_chain(pkt, RAWSOCK_IP6_EXT_MAX, IPPROTO_TCP);
    assert(rawsock_parse_ip6_ext(pkt, total, NULL, &proto, &payload, &payload_len) == 0);
    assert(proto == IPPROTO_TCP);
    assert(payload == pkt + RAWSOCK_IP6_HLEN + (size_t)RAWSOCK_IP6_EXT_MAX * 16);
    assert(payload_len == RAWSOCK_TCP_HLEN);

    total = ip6_ext_chain(pkt, RAWSOCK_IP6_EXT_MAX + 1, IPPROTO_TCP);
    assert(rawsock_parse_ip6_ext(pkt, total, NULL, &proto, &payload, &payload_len) == -1);

    /* A self-referencing chain cannot loop forever either. */
    total = ip6_ext_chain(pkt, 2 * RAWSOCK_IP6_EXT_MAX, IPPROTO_TCP);
    assert(rawsock_parse_ip6_ext(pkt, total, NULL, &proto, &payload, &payload_len) == -1);
}

/* A declared length of zero is an illegal length and must fail safely. */
static void test_ip6_ext_zero_length(void) {
    static const uint8_t kinds[] = {
        RAWSOCK_IP6_EXT_HOPBYHOP,
        RAWSOCK_IP6_EXT_ROUTING,
        RAWSOCK_IP6_EXT_DSTOPTS,
    };
    size_t i;

    for (i = 0; i < sizeof(kinds); ++i) {
        uint8_t pkt[TEST_PKT_CAP];
        size_t off = RAWSOCK_IP6_HLEN;
        uint8_t proto = 0xAB;
        const void* payload = (const void*)pkt;
        size_t payload_len = 0xABCD;

        ip6_base_header(pkt, kinds[i]);
        off += ext_opts(pkt + off, IPPROTO_TCP, 0);  // declares (0 + 1) * 8
        off += l4_tcp(pkt + off, 12345, 443);
        ip6_set_payload_len(pkt, off);

        assert(rawsock_parse_ip6_ext(pkt, off, NULL, &proto, &payload, &payload_len) == -1);
        /* Failure leaves every output untouched. */
        assert(proto == 0xAB);
        assert(payload == (const void*)pkt);
        assert(payload_len == 0xABCD);
    }

    {
        uint8_t pkt[TEST_PKT_CAP];
        size_t off = RAWSOCK_IP6_HLEN;
        ip6_base_header(pkt, RAWSOCK_IP6_EXT_AH);
        off += ext_ah(pkt + off, IPPROTO_TCP, 0);    // declares (0 + 2) * 4
        off += l4_tcp(pkt + off, 12345, 443);
        ip6_set_payload_len(pkt, off);
        assert(rawsock_parse_ip6_ext(pkt, off, NULL, NULL, NULL, NULL) == -1);
    }

    /* Zero length inside a chain is refused as well. */
    {
        uint8_t pkt[TEST_PKT_CAP];
        size_t off = RAWSOCK_IP6_HLEN;
        ip6_base_header(pkt, RAWSOCK_IP6_EXT_HOPBYHOP);
        off += ext_opts(pkt + off, RAWSOCK_IP6_EXT_DSTOPTS, 1);
        off += ext_opts(pkt + off, IPPROTO_TCP, 0);
        off += l4_tcp(pkt + off, 12345, 443);
        ip6_set_payload_len(pkt, off);
        assert(rawsock_parse_ip6_ext(pkt, off, NULL, NULL, NULL, NULL) == -1);
    }
}

/* Truncated packets and lengths that run past the buffer fail safely. */
static void test_ip6_ext_truncated(void) {
    uint8_t pkt[TEST_PKT_CAP];
    size_t off;

    /* Header declares 40 bytes, only 16 of them are present. */
    ip6_base_header(pkt, RAWSOCK_IP6_EXT_HOPBYHOP);
    ext_opts(pkt + RAWSOCK_IP6_HLEN, IPPROTO_TCP, 4);  // declares 40 bytes
    off = RAWSOCK_IP6_HLEN + 16;                       // but only 16 arrived
    ip6_set_payload_len(pkt, off);
    assert(rawsock_parse_ip6_ext(pkt, off, NULL, NULL, NULL, NULL) == -1);

    /* Nothing follows the base header. */
    ip6_base_header(pkt, RAWSOCK_IP6_EXT_DSTOPTS);
    assert(rawsock_parse_ip6_ext(pkt, RAWSOCK_IP6_HLEN, NULL, NULL, NULL, NULL) == -1);

    /* A single byte: the length field itself is missing. */
    ip6_base_header(pkt, RAWSOCK_IP6_EXT_ROUTING);
    pkt[RAWSOCK_IP6_HLEN] = IPPROTO_TCP;
    assert(rawsock_parse_ip6_ext(pkt, RAWSOCK_IP6_HLEN + 1, NULL, NULL, NULL, NULL) == -1);

    /* Fragment header cut short. */
    ip6_base_header(pkt, RAWSOCK_IP6_EXT_FRAGMENT);
    memset(pkt + RAWSOCK_IP6_HLEN, 0, 4);
    pkt[RAWSOCK_IP6_HLEN] = IPPROTO_TCP;
    assert(rawsock_parse_ip6_ext(pkt, RAWSOCK_IP6_HLEN + 4, NULL, NULL, NULL, NULL) == -1);

    /* Chain cut in the middle: the second header never arrives. */
    ip6_base_header(pkt, RAWSOCK_IP6_EXT_HOPBYHOP);
    off = RAWSOCK_IP6_HLEN + ext_opts(pkt + RAWSOCK_IP6_HLEN, RAWSOCK_IP6_EXT_DSTOPTS, 1);
    assert(rawsock_parse_ip6_ext(pkt, off, NULL, NULL, NULL, NULL) == -1);

    /* Not enough for a base header, and not IPv6 at all. */
    ip6_base_header(pkt, IPPROTO_TCP);
    assert(rawsock_parse_ip6_ext(pkt, RAWSOCK_IP6_HLEN - 1, NULL, NULL, NULL, NULL) == -1);
    assert(rawsock_parse_ip6_ext(pkt, 0, NULL, NULL, NULL, NULL) == -1);
    assert(rawsock_parse_ip6_ext(NULL, 64, NULL, NULL, NULL, NULL) == -1);
    pkt[0] = 0x45;
    assert(rawsock_parse_ip6_ext(pkt, 64, NULL, NULL, NULL, NULL) == -1);
}

/* Extension headers that cannot be walked safely are refused, not guessed. */
static void test_ip6_ext_unsupported(void) {
    static const uint8_t kinds[] = {
        RAWSOCK_IP6_EXT_ESP,
        RAWSOCK_IP6_EXT_MOBILITY,
        RAWSOCK_IP6_EXT_HIP,
        RAWSOCK_IP6_EXT_SHIM6,
    };
    size_t i;

    for (i = 0; i < sizeof(kinds); ++i) {
        uint8_t pkt[TEST_PKT_CAP];
        size_t off = RAWSOCK_IP6_HLEN;

        /* Directly after the base header. */
        ip6_base_header(pkt, kinds[i]);
        off += ext_opts(pkt + off, IPPROTO_TCP, 1);
        off += l4_tcp(pkt + off, 12345, 443);
        ip6_set_payload_len(pkt, off);
        assert(rawsock_parse_ip6_ext(pkt, off, NULL, NULL, NULL, NULL) == -1);

        /* And in the middle of an otherwise walkable chain. */
        off = RAWSOCK_IP6_HLEN;
        ip6_base_header(pkt, RAWSOCK_IP6_EXT_HOPBYHOP);
        off += ext_opts(pkt + off, kinds[i], 1);
        off += ext_opts(pkt + off, IPPROTO_TCP, 1);
        off += l4_tcp(pkt + off, 12345, 443);
        ip6_set_payload_len(pkt, off);
        assert(rawsock_parse_ip6_ext(pkt, off, NULL, NULL, NULL, NULL) == -1);
    }
}

/* rawsock_recv_auto() must resolve protocol / L4 behind extension headers and
 * stay byte-for-byte identical for packets without them. Driven through a
 * local socketpair so the test needs no network. */
static void test_recv_auto_ipv6_ext(void) {
    int sv[2];
    uint8_t pkt[TEST_PKT_CAP];
    uint8_t buf[TEST_PKT_CAP];
    rawsock_pkt_t info;
    rawsock_stats_t st;
    rawsock_t s;
    size_t total;
    size_t expected_bytes = 0;
    ssize_t n;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    memset(&s, 0, sizeof s);
    s.fd = sv[0];
    s.af = AF_INET6;
    s.proto = IPPROTO_TCP;

    /* 1. Hop-by-Hop -> Routing -> Destination Options -> TCP. */
    ip6_base_header(pkt, RAWSOCK_IP6_EXT_HOPBYHOP);
    total = RAWSOCK_IP6_HLEN;
    total += ext_opts(pkt + total, RAWSOCK_IP6_EXT_ROUTING, 1);
    total += ext_opts(pkt + total, RAWSOCK_IP6_EXT_DSTOPTS, 1);
    total += ext_opts(pkt + total, IPPROTO_TCP, 1);
    total += l4_tcp(pkt + total, 12345, 443);
    ip6_set_payload_len(pkt, total);
    expected_bytes += total;
    assert(send(sv[1], pkt, total, 0) == (ssize_t)total);
    n = rawsock_recv_auto(&s, buf, sizeof buf, &info);
    assert(n == (ssize_t)total);
    assert(rawsock_last_err(&s) == RSE_OK);
    assert(info.pkt_len == total);
    assert(info.ip_ver == 6);
    assert(info.protocol == IPPROTO_TCP);
    assert(info.l4_parsed == 1);
    assert(info.src_port == 12345);
    assert(info.dst_port == 443);
    assert(info.l4.tcp.doff == 20);
    assert(strcmp(info.src_ip, "2001:db8::1") == 0);
    assert(strcmp(info.dst_ip, "2001:db8::2") == 0);

    /* 2. No extension headers: unchanged behaviour. */
    ip6_base_header(pkt, IPPROTO_TCP);
    total = RAWSOCK_IP6_HLEN + l4_tcp(pkt + RAWSOCK_IP6_HLEN, 4321, 80);
    ip6_set_payload_len(pkt, total);
    expected_bytes += total;
    assert(send(sv[1], pkt, total, 0) == (ssize_t)total);
    n = rawsock_recv_auto(&s, buf, sizeof buf, &info);
    assert(n == (ssize_t)total);
    assert(info.ip_ver == 6);
    assert(info.protocol == IPPROTO_TCP);
    assert(info.l4_parsed == 1);
    assert(info.src_port == 4321);
    assert(info.dst_port == 80);

    /* 3. Unwalkable chain: still returns the packet, no L4 claims. */
    total = ip6_ext_chain(pkt, RAWSOCK_IP6_EXT_MAX + 1, IPPROTO_TCP);
    expected_bytes += total;
    assert(send(sv[1], pkt, total, 0) == (ssize_t)total);
    n = rawsock_recv_auto(&s, buf, sizeof buf, &info);
    assert(n == (ssize_t)total);
    assert(info.ip_ver == 6);
    assert(info.protocol == RAWSOCK_IP6_EXT_DSTOPTS);
    assert(info.l4_parsed == 0);

    /* Return convention and counters are untouched by the new walker. */
    assert(rawsock_stats_snapshot(&s, &st) == 0);
    assert(st.recv_ok == 3);
    assert(st.recv_fail == 0);
    assert(st.bytes_recv == (uint64_t)expected_bytes);

    close(sv[0]);
    close(sv[1]);
}

int main(void) {
    test_invalid_open_sets_global_error();
    test_timeout_updates();
    test_addr_helpers();
    test_address_roundtrips();
    test_parse_ip4_and_l4();
    test_checksums();
    test_parse_ip6();
    test_parse_truncated_headers();
    test_parse_ip6_truncated();
    test_cksum_edge_cases();
    test_pton_invalid();
    test_ip6_ext_valid_chain();
    test_ip6_ext_ah_and_fragment();
    test_ip6_ext_no_ext_headers();
    test_ip6_ext_chain_too_long();
    test_ip6_ext_zero_length();
    test_ip6_ext_truncated();
    test_ip6_ext_unsupported();
    test_recv_auto_ipv6_ext();

    puts("offline_unit_test: all checks passed");
    return 0;
}
