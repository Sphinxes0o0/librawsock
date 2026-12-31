/**
 * @file rawsock_proto.h
 * @brief Optional standalone protocol parsers (ARP, ICMPv6, IGMP, DNS) —
 *        single header, C99 / C++11.
 *
 * This header is deliberately independent of rawsock.h and of every platform
 * header: it needs nothing but <stddef.h>, <stdint.h> and <string.h>. Every
 * function is `static inline`, so there is no implementation macro and no
 * link-time symbol; including it in several translation units is fine. It is
 * also safe to include next to rawsock.h — every name here starts with
 * `rawsock_proto_`.
 *
 * WHAT IT DOES
 *   Decodes the fixed parts of four protocols out of a caller-owned buffer:
 *     - ARP    : IPv4-over-Ethernet, the 28-byte message;
 *     - ICMPv6 : type, code, checksum and the first 32-bit word of the body;
 *     - IGMP   : v1/v2 messages plus the v3 query and v3 report headers;
 *     - DNS    : the 12-byte header, and a bounded walker over the questions
 *                and the resource records, with name compression support.
 *
 * WHAT IT DOES NOT DO
 *   No network activity of any kind: no sockets, no capture, no injection, no
 *   privileges. No dynamic allocation — every output is a caller-owned struct.
 *   Checksums are reported verbatim and never verified, no payload is
 *   reassembled, and no packet is ever modified or written back.
 *
 * RETURN CONTRACT
 *   Every parser returns 0 on success and -1 on failure. On failure the output
 *   struct is left completely untouched (parsers fill a local copy and assign
 *   it only on success), and the optional trailing `err` argument — which may
 *   always be NULL — receives the reason, see rawsock_proto_err_t.
 *   rawsock_proto_strerror() turns a code into a static, never-NULL string.
 *
 * MEMORY SAFETY
 *   Every byte is read only after an explicit length check has proved that the
 *   byte lies inside [data, data + len). A NULL pointer, a short buffer, a
 *   bogus offset, an over-long length field and a DNS compression-pointer loop
 *   all end in -1 without touching memory outside that range. No parser walks
 *   a caller-supplied count blindly: each entry must fit in the remaining
 *   bytes, so iteration is bounded by the message length.
 *
 * BYTE ORDER
 *   Multi-byte fields are converted to host byte order. Addresses (MAC, IPv4,
 *   IGMP group) are reported as raw network-order byte arrays.
 *
 * USAGE
 *   rawsock_proto_arp_t arp;
 *   rawsock_proto_err_t err;
 *   if (rawsock_proto_arp_parse(pkt + 14, len - 14, &arp, &err) != 0)
 *       fprintf(stderr, "arp: %s\n", rawsock_proto_strerror(err));
 *
 *   rawsock_proto_dns_iter_t it;
 *   rawsock_proto_dns_rr_t rr;
 *   if (rawsock_proto_dns_iter_open(&it, msg, len, &err) == 0) {
 *       while (!rawsock_proto_dns_iter_done(&it)) {
 *           if (rawsock_proto_dns_iter_next_rr(&it, &rr, &err) != 0) break;
 *           use rr.name / rr.type / rr.ttl / rr.rdata / rr.rdlength
 *       }
 *   }
 */

#ifndef RAWSOCK_PROTO_H
#define RAWSOCK_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ───────────────  Sizes, limits and protocol constants  ─────────────── */

/** Length of an IPv4-over-Ethernet ARP message, in bytes. */
#define RAWSOCK_PROTO_ARP_LEN 28u

/** ARP hardware type: Ethernet. */
#define RAWSOCK_PROTO_ARP_HTYPE_ETHERNET 1u
/** ARP protocol type: IPv4. */
#define RAWSOCK_PROTO_ARP_PTYPE_IPV4 0x0800u
/** ARP hardware address length this header supports (Ethernet MAC). */
#define RAWSOCK_PROTO_ARP_HLEN 6u
/** ARP protocol address length this header supports (IPv4). */
#define RAWSOCK_PROTO_ARP_PLEN 4u
/** ARP operation: request. */
#define RAWSOCK_PROTO_ARP_OPER_REQUEST 1u
/** ARP operation: reply. */
#define RAWSOCK_PROTO_ARP_OPER_REPLY 2u

/** Bytes of an ICMPv6 message this header reads: 4 header + 4 body. */
#define RAWSOCK_PROTO_ICMP6_LEN 8u

/** Length of the IGMPv1/v2 header, and of the IGMPv3 report header. */
#define RAWSOCK_PROTO_IGMP_LEN 8u
/** Length of the IGMPv3 membership-query header, before the source list. */
#define RAWSOCK_PROTO_IGMP3_QUERY_LEN 12u

/** IGMP type: membership query (v1, v2 and v3 share this value). */
#define RAWSOCK_PROTO_IGMP_TYPE_QUERY 0x11u
/** IGMP type: version 1 membership report. */
#define RAWSOCK_PROTO_IGMP_TYPE_V1_REPORT 0x12u
/** IGMP type: version 2 membership report. */
#define RAWSOCK_PROTO_IGMP_TYPE_V2_REPORT 0x16u
/** IGMP type: version 2 leave group. */
#define RAWSOCK_PROTO_IGMP_TYPE_V2_LEAVE 0x17u
/** IGMP type: version 3 membership report. */
#define RAWSOCK_PROTO_IGMP_TYPE_V3_REPORT 0x22u

/** Length of the DNS message header, in bytes. */
#define RAWSOCK_PROTO_DNS_HDR_LEN 12u

/** Longest expanded domain name on the wire, in octets (RFC 1035). */
#define RAWSOCK_PROTO_DNS_NAME_MAX 255u

/**
 * Compression pointers followed while expanding one name. Every pointer must
 * point at an offset that has not been followed yet, so a cycle is detected
 * immediately; this cap bounds pathological chains of distinct pointers.
 * Define it before including this header to change the budget.
 */
#ifndef RAWSOCK_PROTO_DNS_MAX_PTR
#define RAWSOCK_PROTO_DNS_MAX_PTR 16u
#endif

/** Smallest possible question: root name + QTYPE + QCLASS. */
#define RAWSOCK_PROTO_DNS_Q_MIN_LEN 5u
/** Smallest possible record: root name + TYPE + CLASS + TTL + RDLENGTH. */
#define RAWSOCK_PROTO_DNS_RR_MIN_LEN 11u

/** Section of the entry most recently returned by the DNS walker. */
#define RAWSOCK_PROTO_DNS_SEC_QUESTION 0u
#define RAWSOCK_PROTO_DNS_SEC_ANSWER 1u
#define RAWSOCK_PROTO_DNS_SEC_AUTHORITY 2u
#define RAWSOCK_PROTO_DNS_SEC_ADDITIONAL 3u

/* ───────────────  Status codes  ─────────────── */

typedef enum rawsock_proto_err {
    RAWSOCK_PROTO_OK = 0,     /**< success */
    RAWSOCK_PROTO_END,        /**< walker exhausted: nothing left to decode */
    RAWSOCK_PROTO_ERR_ARG,    /**< NULL pointer or empty output buffer */
    RAWSOCK_PROTO_ERR_TRUNC,  /**< buffer ends inside a field that must exist */
    RAWSOCK_PROTO_ERR_FIELD,  /**< unsupported or invalid field value */
    RAWSOCK_PROTO_ERR_BOUNDS, /**< an offset or length points outside the
                                   message */
    RAWSOCK_PROTO_ERR_NAME,   /**< malformed domain name */
    RAWSOCK_PROTO_ERR_LOOP,   /**< compression pointer loop, or more than
                                   RAWSOCK_PROTO_DNS_MAX_PTR pointers in one
                                   name */
    RAWSOCK_PROTO_ERR_LIMIT,  /**< caller buffer too small for the name */
    RAWSOCK_PROTO_ERR_STATE   /**< walker used out of order or after a
                                   failure */
} rawsock_proto_err_t;

/* ───────────────  Output structs  ─────────────── */

/**
 * Decoded IPv4-over-Ethernet ARP message. Addresses are raw network-order
 * bytes. Untouched when a parse fails.
 */
typedef struct rawsock_proto_arp {
    uint16_t htype;                /**< hardware type, always 1 here */
    uint16_t ptype;                /**< protocol type, always 0x0800 here */
    uint8_t  hlen;                 /**< hardware address length, always 6 */
    uint8_t  plen;                 /**< protocol address length, always 4 */
    uint16_t oper;                 /**< 1 = request, 2 = reply, verbatim */
    uint8_t  sha[RAWSOCK_PROTO_ARP_HLEN]; /**< sender hardware address */
    uint8_t  spa[RAWSOCK_PROTO_ARP_PLEN]; /**< sender protocol address */
    uint8_t  tha[RAWSOCK_PROTO_ARP_HLEN]; /**< target hardware address */
    uint8_t  tpa[RAWSOCK_PROTO_ARP_PLEN]; /**< target protocol address */
} rawsock_proto_arp_t;

/**
 * Decoded ICMPv6 prefix. Untouched when the parse fails.
 */
typedef struct rawsock_proto_icmp6 {
    uint8_t  type;   /**< ICMPv6 type, verbatim */
    uint8_t  code;   /**< ICMPv6 code, verbatim */
    uint16_t check;  /**< checksum, host order, never verified */
    uint32_t body;   /**< first 32-bit word of the message body, host order */
} rawsock_proto_icmp6_t;

/**
 * Decoded IGMP header. Fields that do not exist in the message's version stay
 * zero. Untouched when the parse fails.
 */
typedef struct rawsock_proto_igmp {
    uint8_t  type;      /**< IGMP type, verbatim */
    uint8_t  code;      /**< code; the reserved byte for a v3 report */
    uint16_t check;     /**< checksum, host order, never verified */
    uint8_t  group[4];  /**< group address, network order; zero when absent */
    uint8_t  version;   /**< 1, 2 or 3 as detected from type and length */
    uint8_t  has_group; /**< 1 when `group` carries a real address */
    uint8_t  s_flag;    /**< v3 query: suppress router-side processing */
    uint8_t  qrv;       /**< v3 query: querier's robustness variable */
    uint8_t  qqic;      /**< v3 query: querier's query interval code */
    uint16_t nsrc;      /**< v3 query: number of source addresses */
    uint16_t ngroups;   /**< v3 report: number of group records */
} rawsock_proto_igmp_t;

/**
 * Decoded DNS message header. Every field is reported verbatim; the flag bits
 * are additionally split out for convenience. Untouched when the parse fails.
 */
typedef struct rawsock_proto_dns_hdr {
    uint16_t id;       /**< transaction id */
    uint16_t flags;    /**< raw flags word, host order */
    uint16_t qdcount;  /**< question count */
    uint16_t ancount;  /**< answer record count */
    uint16_t nscount;  /**< authority record count */
    uint16_t arcount;  /**< additional record count */
    uint8_t  qr;       /**< 0 = query, 1 = response */
    uint8_t  opcode;   /**< opcode, 4 bits */
    uint8_t  aa;       /**< authoritative answer */
    uint8_t  tc;       /**< truncated */
    uint8_t  rd;       /**< recursion desired */
    uint8_t  ra;       /**< recursion available */
    uint8_t  z;        /**< reserved bit */
    uint8_t  ad;       /**< authentic data */
    uint8_t  cd;       /**< checking disabled */
    uint8_t  rcode;    /**< response code, low 4 bits */
} rawsock_proto_dns_hdr_t;

/**
 * One decoded DNS question. `name` is the presentation form: labels joined by
 * dots, no trailing dot, "." for the root. Untouched when the call fails.
 */
typedef struct rawsock_proto_dns_q {
    char     name[RAWSOCK_PROTO_DNS_NAME_MAX + 1]; /**< NUL-terminated */
    uint16_t type;      /**< QTYPE, host order */
    uint16_t rr_class;  /**< QCLASS, host order (`class` is a C++ keyword) */
} rawsock_proto_dns_q_t;

/**
 * One decoded DNS resource record. `rdata` points into the caller's message
 * and stays valid only while that message does. Untouched when the call fails.
 */
typedef struct rawsock_proto_dns_rr {
    char     name[RAWSOCK_PROTO_DNS_NAME_MAX + 1]; /**< NUL-terminated */
    uint16_t type;      /**< TYPE, host order */
    uint16_t rr_class;  /**< CLASS, host order */
    uint32_t ttl;       /**< TTL, host order */
    uint16_t rdlength;  /**< RDATA length, host order */
    size_t   rdata_off; /**< offset of RDATA inside the message */
    const unsigned char *rdata; /**< == message + rdata_off */
} rawsock_proto_dns_rr_t;

/**
 * Bounded DNS walker. Zero-initialise it or leave it untouched and hand it to
 * rawsock_proto_dns_iter_open(); the message bytes stay owned by the caller.
 *
 * The walker visits the sections in wire order: questions first, then answer,
 * authority and additional records. Every entry must fit in the remaining
 * bytes, so the number of iterations is bounded by the message length no
 * matter what the header counts claim.
 */
typedef struct rawsock_proto_dns_iter {
    const unsigned char    *msg;     /**< caller-owned message, may be NULL */
    size_t                  len;     /**< message length in bytes */
    size_t                  off;     /**< offset of the next unread entry */
    rawsock_proto_dns_hdr_t hdr;     /**< decoded message header */
    uint16_t                q_left;  /**< questions not decoded yet */
    uint16_t                an_left; /**< answer records not decoded yet */
    uint16_t                ns_left; /**< authority records not decoded yet */
    uint16_t                ar_left; /**< additional records not decoded yet */
    uint8_t                 section; /**< section of the last entry decoded */
    uint8_t                 failed;  /**< sticky: 1 once an entry failed */
} rawsock_proto_dns_iter_t;

/* ───────────────  Internal helpers  ─────────────── */

/** Read a big-endian uint16_t from two bytes. */
static inline uint16_t rawsock_proto_be16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/** Read a big-endian uint32_t from four bytes. */
static inline uint32_t rawsock_proto_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/** Store `code` in `err` when it is not NULL and return -1. */
static inline int rawsock_proto_fail(rawsock_proto_err_t *err,
                                     rawsock_proto_err_t code)
{
    if (err) *err = code;
    return -1;
}

/** Store RAWSOCK_PROTO_OK in `err` when it is not NULL and return 0. */
static inline int rawsock_proto_ok(rawsock_proto_err_t *err)
{
    if (err) *err = RAWSOCK_PROTO_OK;
    return 0;
}

/* ───────────────  ARP  ─────────────── */

/**
 * Parse an IPv4-over-Ethernet ARP message.
 *
 * @param data first byte of the ARP message, i.e. after the Ethernet header
 * @param len  number of bytes available at `data`
 * @param out  receives the decoded message; untouched on failure
 * @param err  optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `data` or `out`),
 *         ERR_TRUNC (fewer than RAWSOCK_PROTO_ARP_LEN bytes) or ERR_FIELD
 *         (anything other than htype 1 / ptype 0x0800 / hlen 6 / plen 4 —
 *         other ARP shapes are rejected rather than guessed at).
 *         Bytes past the 28-byte message are ignored, so trailing Ethernet
 *         padding is fine. `oper` is reported verbatim and is not validated.
 */
static inline int rawsock_proto_arp_parse(const void *data, size_t len,
                                          rawsock_proto_arp_t *out,
                                          rawsock_proto_err_t *err)
{
    const unsigned char *p;
    rawsock_proto_arp_t a;

    if (!data || !out)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);
    if (len < RAWSOCK_PROTO_ARP_LEN)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);

    p = (const unsigned char *)data;
    a.htype = rawsock_proto_be16(p + 0);
    a.ptype = rawsock_proto_be16(p + 2);
    a.hlen  = p[4];
    a.plen  = p[5];
    a.oper  = rawsock_proto_be16(p + 6);

    if (a.htype != RAWSOCK_PROTO_ARP_HTYPE_ETHERNET ||
        a.ptype != RAWSOCK_PROTO_ARP_PTYPE_IPV4 ||
        a.hlen != RAWSOCK_PROTO_ARP_HLEN ||
        a.plen != RAWSOCK_PROTO_ARP_PLEN) {
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_FIELD);
    }

    memcpy(a.sha, p + 8, RAWSOCK_PROTO_ARP_HLEN);
    memcpy(a.spa, p + 14, RAWSOCK_PROTO_ARP_PLEN);
    memcpy(a.tha, p + 18, RAWSOCK_PROTO_ARP_HLEN);
    memcpy(a.tpa, p + 24, RAWSOCK_PROTO_ARP_PLEN);

    *out = a;
    return rawsock_proto_ok(err);
}

/* ───────────────  ICMPv6  ─────────────── */

/**
 * Parse the ICMPv6 prefix: type, code, checksum and the first 32-bit word of
 * the message body.
 *
 * @param data first byte of the ICMPv6 message, i.e. after the IPv6 header
 * @param len  number of bytes available at `data`
 * @param out  receives the decoded prefix; untouched on failure
 * @param err  optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `data` or `out`) or
 *         ERR_TRUNC (fewer than RAWSOCK_PROTO_ICMP6_LEN bytes). Bytes past the
 *         8-byte prefix are ignored; type, code and checksum are reported
 *         verbatim and the checksum is never verified.
 */
static inline int rawsock_proto_icmp6_parse(const void *data, size_t len,
                                            rawsock_proto_icmp6_t *out,
                                            rawsock_proto_err_t *err)
{
    const unsigned char *p;
    rawsock_proto_icmp6_t c;

    if (!data || !out)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);
    if (len < RAWSOCK_PROTO_ICMP6_LEN)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);

    p = (const unsigned char *)data;
    c.type  = p[0];
    c.code  = p[1];
    c.check = rawsock_proto_be16(p + 2);
    c.body  = rawsock_proto_be32(p + 4);

    *out = c;
    return rawsock_proto_ok(err);
}

/* ───────────────  IGMP  ─────────────── */

/**
 * Parse an IGMP header, v1/v2 and v3.
 *
 * VERSION DETECTION
 *   - type 0x11 (query): 12 bytes or more is parsed as an IGMPv3 query
 *     (group address, S/QRV, QQIC, source count); a shorter query is parsed as
 *     IGMPv2. The first 8 bytes are identical in both versions, so a query
 *     that was cut short is still decoded correctly as far as it goes.
 *   - type 0x22 is an IGMPv3 report: the 8-byte header is parsed and the
 *     group-record count is reported. Bytes 4..7 are reserved there, so
 *     `has_group` is 0 and `group` stays zero. The group records themselves
 *     are not walked.
 *   - types 0x12, 0x16 and 0x17 are the v1 report, v2 report and v2 leave:
 *     8 bytes, group address present.
 *   - any other type is rejected.
 *
 * @param data first byte of the IGMP message, i.e. after the IPv4 header
 * @param len  number of bytes available at `data`
 * @param out  receives the decoded header; untouched on failure
 * @param err  optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `data` or `out`),
 *         ERR_TRUNC (fewer than 8 bytes, or a v3 query whose declared source
 *         list does not fit in `len`) or ERR_FIELD (unknown IGMP type).
 *         `code` and `check` are reported verbatim; the checksum is never
 *         verified and the reserved bits are ignored.
 */
static inline int rawsock_proto_igmp_parse(const void *data, size_t len,
                                           rawsock_proto_igmp_t *out,
                                           rawsock_proto_err_t *err)
{
    const unsigned char *p;
    rawsock_proto_igmp_t g;

    if (!data || !out)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);
    if (len < RAWSOCK_PROTO_IGMP_LEN)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);

    p = (const unsigned char *)data;
    memset(&g, 0, sizeof(g));
    g.type  = p[0];
    g.code  = p[1];
    g.check = rawsock_proto_be16(p + 2);

    if (g.type == RAWSOCK_PROTO_IGMP_TYPE_V3_REPORT) {
        g.version  = 3;
        g.has_group = 0;
        g.ngroups  = rawsock_proto_be16(p + 6);
    } else if (g.type == RAWSOCK_PROTO_IGMP_TYPE_QUERY) {
        memcpy(g.group, p + 4, 4);
        g.has_group = 1;
        if (len >= RAWSOCK_PROTO_IGMP3_QUERY_LEN) {
            size_t need;
            g.version = 3;
            g.s_flag  = (uint8_t)((p[8] >> 3) & 0x01u);
            g.qrv     = (uint8_t)(p[8] & 0x07u);
            g.qqic    = p[9];
            g.nsrc    = rawsock_proto_be16(p + 10);
            need = (size_t)RAWSOCK_PROTO_IGMP3_QUERY_LEN +
                   (size_t)g.nsrc * 4u;
            if (len < need)
                return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
        } else {
            g.version = 2;
        }
    } else if (g.type == RAWSOCK_PROTO_IGMP_TYPE_V1_REPORT) {
        memcpy(g.group, p + 4, 4);
        g.version   = 1;
        g.has_group = 1;
    } else if (g.type == RAWSOCK_PROTO_IGMP_TYPE_V2_REPORT ||
               g.type == RAWSOCK_PROTO_IGMP_TYPE_V2_LEAVE) {
        memcpy(g.group, p + 4, 4);
        g.version   = 2;
        g.has_group = 1;
    } else {
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_FIELD);
    }

    *out = g;
    return rawsock_proto_ok(err);
}

/* ───────────────  DNS: header  ─────────────── */

/**
 * Parse the 12-byte DNS message header.
 *
 * @param msg first byte of the DNS message, i.e. after the UDP header
 * @param len number of bytes available at `msg`
 * @param out receives the decoded header; untouched on failure
 * @param err optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `msg` or `out`) or
 *         ERR_TRUNC (fewer than 12 bytes). No field is rejected: counts and
 *         flags are reported verbatim, and the walker validates the entries
 *         they announce.
 */
static inline int rawsock_proto_dns_parse_header(const void *msg, size_t len,
                                                 rawsock_proto_dns_hdr_t *out,
                                                 rawsock_proto_err_t *err)
{
    const unsigned char *p;
    rawsock_proto_dns_hdr_t h;

    if (!msg || !out)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);
    if (len < RAWSOCK_PROTO_DNS_HDR_LEN)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);

    p = (const unsigned char *)msg;
    h.id      = rawsock_proto_be16(p + 0);
    h.flags   = rawsock_proto_be16(p + 2);
    h.qdcount = rawsock_proto_be16(p + 4);
    h.ancount = rawsock_proto_be16(p + 6);
    h.nscount = rawsock_proto_be16(p + 8);
    h.arcount = rawsock_proto_be16(p + 10);

    h.qr     = (uint8_t)((h.flags >> 15) & 0x01u);
    h.opcode = (uint8_t)((h.flags >> 11) & 0x0Fu);
    h.aa     = (uint8_t)((h.flags >> 10) & 0x01u);
    h.tc     = (uint8_t)((h.flags >> 9) & 0x01u);
    h.rd     = (uint8_t)((h.flags >> 8) & 0x01u);
    h.ra     = (uint8_t)((h.flags >> 7) & 0x01u);
    h.z      = (uint8_t)((h.flags >> 6) & 0x01u);
    h.ad     = (uint8_t)((h.flags >> 5) & 0x01u);
    h.cd     = (uint8_t)((h.flags >> 4) & 0x01u);
    h.rcode  = (uint8_t)(h.flags & 0x0Fu);

    *out = h;
    return rawsock_proto_ok(err);
}

/* ───────────────  DNS: names  ─────────────── */

/**
 * Expand the domain name stored at `off` inside a DNS message, following
 * compression pointers.
 *
 * The presentation form written to `out` joins the labels with dots, adds no
 * trailing dot and writes "." for the root name. Label bytes are copied
 * verbatim: no escaping is performed.
 *
 * @param msg      first byte of the DNS message
 * @param len      number of bytes available at `msg`
 * @param off      offset of the encoded name inside the message
 * @param out      destination for the NUL-terminated presentation form
 * @param out_cap  size of `out`, at least 1
 * @param next_off optional: offset just past the encoded name, i.e. where the
 *                 next field starts in the original stream even when the name
 *                 was expanded through pointers
 * @param err      optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `msg` or `out`, or
 *         `out_cap` == 0), ERR_BOUNDS (`off` past the message, or a pointer
 *         target outside it), ERR_TRUNC (the message ends inside a label, a
 *         length byte or a pointer), ERR_NAME (reserved label type 0x40/0x80,
 *         or an expanded name longer than RAWSOCK_PROTO_DNS_NAME_MAX octets),
 *         ERR_LIMIT (`out` too small for the expanded name) or ERR_LOOP (a
 *         pointer cycle, or more than RAWSOCK_PROTO_DNS_MAX_PTR pointers).
 *         The name is fully validated before `out_cap` is checked, so a
 *         malformed message reports its own error even when `out` is also too
 *         small. `out` is left untouched on failure.
 */
static inline int rawsock_proto_dns_read_name(const void *msg, size_t len,
                                              size_t off, char *out,
                                              size_t out_cap, size_t *next_off,
                                              rawsock_proto_err_t *err)
{
    const unsigned char *p;
    char tmp[RAWSOCK_PROTO_DNS_NAME_MAX + 1];  /* built here, copied on success */
    size_t seen[RAWSOCK_PROTO_DNS_MAX_PTR];
    size_t nseen = 0;  /* pointers followed so far */
    size_t n = 0;      /* characters written to `tmp` */
    size_t wire = 0;   /* expanded wire octets, length bytes included */
    size_t cursor;
    size_t end = 0;    /* offset just past the encoded name */
    size_t required;
    int jumped = 0;
    int first = 1;

    if (!msg || !out || out_cap == 0u)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);
    if (off >= len)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_BOUNDS);

    p = (const unsigned char *)msg;
    cursor = off;

    for (;;) {
        unsigned b;
        size_t label_len;
        size_t need;
        size_t i;

        if (cursor >= len)
            return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
        b = p[cursor];

        if ((b & 0xC0u) == 0xC0u) {            /* compression pointer */
            size_t target;
            if (len - cursor < 2u)
                return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
            target = (size_t)(((b & 0x3Fu) << 8) | (unsigned)p[cursor + 1u]);
            if (target >= len)
                return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_BOUNDS);
            for (i = 0; i < nseen; i++) {
                if (seen[i] == target)
                    return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_LOOP);
            }
            if (nseen >= (size_t)RAWSOCK_PROTO_DNS_MAX_PTR)
                return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_LOOP);
            seen[nseen++] = target;
            if (!jumped) {
                end = cursor + 2u;
                jumped = 1;
            }
            cursor = target;
            continue;
        }

        if ((b & 0xC0u) != 0u)                  /* 0x40 / 0x80: reserved */
            return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_NAME);

        label_len = (size_t)(b & 0x3Fu);
        if (label_len == 0u) {                  /* root label ends the name */
            if (!jumped) end = cursor + 1u;
            break;
        }
        if (len - cursor - 1u < label_len)      /* cursor < len: no underflow */
            return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);

        /* +1 length byte, +1 root octet that must still fit. */
        if (wire + 1u + label_len + 1u > (size_t)RAWSOCK_PROTO_DNS_NAME_MAX)
            return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_NAME);

        need = n + (first ? 0u : 1u) + label_len;
        if (need > (size_t)RAWSOCK_PROTO_DNS_NAME_MAX)  /* `tmp` capacity */
            return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_NAME);

        if (!first) tmp[n++] = '.';
        memcpy(tmp + n, p + cursor + 1u, label_len);
        n += label_len;
        wire += 1u + label_len;
        first = 0;
        cursor += 1u + label_len;
    }

    if (first) {                                /* nothing but the root */
        tmp[0] = '.';
        tmp[1] = '\0';
        required = 2u;
    } else {
        tmp[n] = '\0';
        required = n + 1u;
    }

    if (required > out_cap)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_LIMIT);

    memcpy(out, tmp, required);
    if (next_off) *next_off = end;
    return rawsock_proto_ok(err);
}

/* ───────────────  DNS: bounded walker  ─────────────── */

/**
 * Start walking a DNS message.
 *
 * @param it  walker state, zeroed here on every path except ERR_ARG
 * @param msg first byte of the DNS message
 * @param len number of bytes available at `msg`
 * @param err optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `it` or `msg`, walker
 *         untouched) or ERR_TRUNC (fewer than 12 bytes, walker left zeroed
 *         and marked failed). A failed walker reports ERR_STATE from the
 *         next_* calls and rawsock_proto_dns_iter_done() returns 1.
 */
static inline int rawsock_proto_dns_iter_open(rawsock_proto_dns_iter_t *it,
                                              const void *msg, size_t len,
                                              rawsock_proto_err_t *err)
{
    if (!it || !msg)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);

    memset(it, 0, sizeof(*it));
    if (len < RAWSOCK_PROTO_DNS_HDR_LEN) {
        it->failed = 1;
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
    }

    it->msg = (const unsigned char *)msg;
    it->len = len;
    it->off = RAWSOCK_PROTO_DNS_HDR_LEN;
    if (rawsock_proto_dns_parse_header(msg, len, &it->hdr, err) != 0) {
        it->failed = 1;
        return -1;
    }
    it->q_left  = it->hdr.qdcount;
    it->an_left = it->hdr.ancount;
    it->ns_left = it->hdr.nscount;
    it->ar_left = it->hdr.arcount;
    it->section = (uint8_t)RAWSOCK_PROTO_DNS_SEC_QUESTION;
    return rawsock_proto_ok(err);
}

/**
 * Decode the next question.
 *
 * @param it  walker opened by rawsock_proto_dns_iter_open()
 * @param out receives the decoded question; untouched on failure
 * @param err optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `it` or `out`, walker not
 *         poisoned), ERR_STATE (walker already failed), END (no question
 *         left), or TRUNC / BOUNDS / NAME / LOOP / LIMIT from the message
 *         itself — each of which poisons the walker. A poisoned walker keeps
 *         answering ERR_STATE, and rawsock_proto_dns_iter_done() returns 1 so
 *         that a loop that ignores the return value still terminates.
 */
static inline int rawsock_proto_dns_iter_next_question(
    rawsock_proto_dns_iter_t *it, rawsock_proto_dns_q_t *out,
    rawsock_proto_err_t *err)
{
    rawsock_proto_dns_q_t q;
    size_t next = 0;

    if (!it || !out)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);
    if (it->failed)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_STATE);
    if (it->q_left == 0u)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_END);

    if (it->off > it->len ||
        it->len - it->off < (size_t)RAWSOCK_PROTO_DNS_Q_MIN_LEN) {
        it->failed = 1;
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
    }

    memset(&q, 0, sizeof(q));
    if (rawsock_proto_dns_read_name(it->msg, it->len, it->off, q.name,
                                    sizeof(q.name), &next, err) != 0) {
        it->failed = 1;
        return -1;
    }
    if (next > it->len || it->len - next < 4u) {
        it->failed = 1;
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
    }

    q.type     = rawsock_proto_be16(it->msg + next);
    q.rr_class = rawsock_proto_be16(it->msg + next + 2u);

    it->off     = next + 4u;
    it->q_left  = (uint16_t)(it->q_left - 1u);
    it->section = (uint8_t)RAWSOCK_PROTO_DNS_SEC_QUESTION;

    *out = q;
    return rawsock_proto_ok(err);
}

/**
 * Decode the next resource record, taking the answer section first, then the
 * authority and the additional section. All questions must have been decoded
 * first.
 *
 * @param it  walker opened by rawsock_proto_dns_iter_open()
 * @param out receives the decoded record; untouched on failure
 * @param err optional reason out-parameter
 *
 * @return 0 on success, -1 on failure: ERR_ARG (NULL `it` or `out`, walker not
 *         poisoned), END (no record left), ERR_STATE (walker already failed,
 *         or questions still pending), or TRUNC / BOUNDS / NAME / LOOP / LIMIT
 *         from the message itself — each of which poisons the walker. RDATA
 *         bytes are never read: only their offset and length are reported, and
 *         a record whose RDLENGTH does not fit in the message is rejected.
 */
static inline int rawsock_proto_dns_iter_next_rr(
    rawsock_proto_dns_iter_t *it, rawsock_proto_dns_rr_t *out,
    rawsock_proto_err_t *err)
{
    rawsock_proto_dns_rr_t rr;
    size_t next = 0;
    unsigned section;

    if (!it || !out)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_ARG);
    if (it->failed)
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_STATE);
    if (it->q_left != 0u) {                     /* questions come first */
        it->failed = 1;
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_STATE);
    }

    if (it->an_left != 0u) {
        section = RAWSOCK_PROTO_DNS_SEC_ANSWER;
    } else if (it->ns_left != 0u) {
        section = RAWSOCK_PROTO_DNS_SEC_AUTHORITY;
    } else if (it->ar_left != 0u) {
        section = RAWSOCK_PROTO_DNS_SEC_ADDITIONAL;
    } else {
        return rawsock_proto_fail(err, RAWSOCK_PROTO_END);
    }

    if (it->off > it->len ||
        it->len - it->off < (size_t)RAWSOCK_PROTO_DNS_RR_MIN_LEN) {
        it->failed = 1;
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
    }

    memset(&rr, 0, sizeof(rr));
    if (rawsock_proto_dns_read_name(it->msg, it->len, it->off, rr.name,
                                    sizeof(rr.name), &next, err) != 0) {
        it->failed = 1;
        return -1;
    }
    if (next > it->len || it->len - next < 10u) {
        it->failed = 1;
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_TRUNC);
    }

    rr.type      = rawsock_proto_be16(it->msg + next);
    rr.rr_class  = rawsock_proto_be16(it->msg + next + 2u);
    rr.ttl       = rawsock_proto_be32(it->msg + next + 4u);
    rr.rdlength  = rawsock_proto_be16(it->msg + next + 8u);
    rr.rdata_off = next + 10u;
    if (it->len - rr.rdata_off < (size_t)rr.rdlength) {
        it->failed = 1;
        return rawsock_proto_fail(err, RAWSOCK_PROTO_ERR_BOUNDS);
    }
    rr.rdata = it->msg + rr.rdata_off;

    it->off     = rr.rdata_off + (size_t)rr.rdlength;
    it->section = (uint8_t)section;
    switch (section) {
        case RAWSOCK_PROTO_DNS_SEC_ANSWER:
            it->an_left = (uint16_t)(it->an_left - 1u);
            break;
        case RAWSOCK_PROTO_DNS_SEC_AUTHORITY:
            it->ns_left = (uint16_t)(it->ns_left - 1u);
            break;
        default:
            it->ar_left = (uint16_t)(it->ar_left - 1u);
            break;
    }

    *out = rr;
    return rawsock_proto_ok(err);
}

/**
 * @return 1 when there is nothing left to decode — every declared entry was
 *         consumed, or the walker has failed — and 0 while entries remain.
 *         Returns 1 for a NULL walker. Always check the next_* return value:
 *         this predicate only guarantees that a loop terminates.
 */
static inline int rawsock_proto_dns_iter_done(
    const rawsock_proto_dns_iter_t *it)
{
    if (!it) return 1;
    if (it->failed) return 1;
    return it->q_left == 0u && it->an_left == 0u && it->ns_left == 0u &&
           it->ar_left == 0u;
}

/* ───────────────  Diagnostics  ─────────────── */

/** Human-readable, static, never-NULL description of a status code. */
static inline const char *rawsock_proto_strerror(rawsock_proto_err_t e)
{
    switch (e) {
        case RAWSOCK_PROTO_OK:          return "Success";
        case RAWSOCK_PROTO_END:         return "No further DNS entries";
        case RAWSOCK_PROTO_ERR_ARG:     return "Invalid argument";
        case RAWSOCK_PROTO_ERR_TRUNC:   return "Buffer ends inside a required field";
        case RAWSOCK_PROTO_ERR_FIELD:   return "Unsupported or invalid protocol field";
        case RAWSOCK_PROTO_ERR_BOUNDS:  return "Offset or length points outside the message";
        case RAWSOCK_PROTO_ERR_NAME:    return "Malformed domain name";
        case RAWSOCK_PROTO_ERR_LOOP:    return "DNS compression pointer loop or jump budget exhausted";
        case RAWSOCK_PROTO_ERR_LIMIT:   return "Caller buffer too small for the decoded name";
        case RAWSOCK_PROTO_ERR_STATE:   return "DNS walker used out of order or after a failure";
        default:                        return "Unknown rawsock_proto status";
    }
}

#endif /* RAWSOCK_PROTO_H */
