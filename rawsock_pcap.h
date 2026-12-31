/**
 * @file rawsock_pcap.h
 * @brief Optional standalone classic-PCAP offline reader — single header, C99 / C++11.
 *
 * This header is deliberately independent of rawsock.h and of every platform
 * header: it needs nothing but <stdio.h>, <stdint.h>, <stddef.h> and <string.h>.
 * Every function is `static inline`, so there is no implementation macro and no
 * link-time symbol; including it in several translation units is fine.
 *
 * WHAT IT DOES
 *   Reads a classic libpcap savefile from a caller-owned FILE* and copies each
 *   record's captured bytes into a caller-owned buffer, handing back the record
 *   metadata (timestamps, captured length, wire length).
 *
 * WHAT IT DOES NOT DO
 *   No network activity of any kind. No live capture, no sockets, no replay,
 *   no packet injection, and no packet processing: record bytes are returned
 *   verbatim and are never inspected or parsed. No dynamic allocation.
 *
 * SUPPORTED FORMATS
 *   Classic pcap only: 24-byte global header + 16-byte record headers.
 *   - byte order: files written by either endianness are handled (the magic is
 *     read in host order and classified as native or swapped);
 *   - timestamps: microsecond magic 0xa1b2c3d4 and nanosecond magic 0xa1b23c4d.
 *   PCAPNG (0x0a0d0d0a), the deprecated "modified pcap" magic (0xa1b2cd34) and
 *   any other magic are rejected with RAWSOCK_PCAP_ERR_MAGIC.
 *
 * USAGE
 *   FILE* fp = fopen("capture.pcap", "rb");          // caller owns fp
 *   rawsock_pcap_reader_t r;
 *   if (rawsock_pcap_open(&r, fp) != RAWSOCK_PCAP_OK) { ... }
 *
 *   unsigned char buf[65536];                         // caller owns buf
 *   rawsock_pcap_rec_t rec;
 *   for (;;) {
 *       rawsock_pcap_status_t st = rawsock_pcap_next(&r, buf, sizeof buf, &rec);
 *       if (st == RAWSOCK_PCAP_EOF) break;            // clean end of file
 *       if (st != RAWSOCK_PCAP_OK) {                  // fatal: reader is poisoned
 *           fprintf(stderr, "%s\n", rawsock_pcap_strerror(st));
 *           break;
 *       }
 *       use rec.ts_sec / rec.ts_subsec / rec.incl_len / rec.orig_len / rec.data
 *   }
 *   rawsock_pcap_close(&r);                           // does NOT fclose(fp)
 *   fclose(fp);
 *
 * EOF / ERROR CONTRACT
 *   - RAWSOCK_PCAP_EOF is returned only at a record boundary, when the stream
 *     has no further bytes. It is sticky: every later rawsock_pcap_next() call
 *     returns RAWSOCK_PCAP_EOF again and does not touch the stream.
 *   - Every other non-OK status from rawsock_pcap_next() is fatal for the
 *     reader: `failed` is set, the stream position becomes unspecified, and
 *     every later rawsock_pcap_next() call returns RAWSOCK_PCAP_ERR_STATE
 *     without reading. Recover by closing the reader and opening it again; the
 *     caller decides whether to rewind or abandon the file.
 *   - On any status other than RAWSOCK_PCAP_OK, `*rec` is left completely
 *     untouched. The caller's buffer may hold partial bytes from a truncated
 *     payload read and must not be trusted.
 *   - A short read that is not caused by a stdio error is reported as
 *     RAWSOCK_PCAP_ERR_TRUNC; a stdio error is reported as RAWSOCK_PCAP_ERR_IO.
 *   - rawsock_pcap_open() reads exactly 24 bytes from the current stream
 *     position. On failure the reader is left closed (all fields zero, `fp` is
 *     NULL) apart from `status`, so rawsock_pcap_next() on it returns
 *     RAWSOCK_PCAP_ERR_STATE.
 *   - RAWSOCK_PCAP_ERR_ARG never modifies the reader and never poisons it.
 *
 * VALIDATION RULES
 *   Global header: magic must be one of the four supported values; major
 *   version must be 2 (minor is recorded, not validated); snaplen must be
 *   non-zero and must not exceed RAWSOCK_PCAP_MAX_SNAPLEN.
 *   Record: incl_len must not exceed RAWSOCK_PCAP_MAX_SNAPLEN (ERR_TOO_BIG),
 *   must not exceed the file's snaplen and must not exceed orig_len
 *   (ERR_RECORD), and must fit the caller's buffer (ERR_TOO_BIG). Records are
 *   never silently truncated or skipped: an oversized record fails the reader.
 *   ts_subsec is reported verbatim and is not range-checked.
 */

#ifndef RAWSOCK_PCAP_H
#define RAWSOCK_PCAP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ───────────────  Limits and on-disk sizes  ─────────────── */

/**
 * Hard upper bound accepted for the global header snaplen and for a record's
 * incl_len. Matches libpcap's MAXIMUM_SNAPLEN. Define it before including this
 * header to change the accepted range.
 */
#ifndef RAWSOCK_PCAP_MAX_SNAPLEN
#define RAWSOCK_PCAP_MAX_SNAPLEN 262144u
#endif

/** Size of the classic pcap global header, in bytes. */
#define RAWSOCK_PCAP_GLOBAL_HDR_LEN 24u

/** Size of a classic pcap record header, in bytes. */
#define RAWSOCK_PCAP_RECORD_HDR_LEN 16u

/*
 * Magic numbers as they appear when the first four bytes of the file are read
 * in host byte order. The *_SWAPPED forms are the same file written by a host
 * of the opposite endianness.
 */
#define RAWSOCK_PCAP_MAGIC_US         0xa1b2c3d4u
#define RAWSOCK_PCAP_MAGIC_US_SWAPPED 0xd4c3b2a1u
#define RAWSOCK_PCAP_MAGIC_NS         0xa1b23c4du
#define RAWSOCK_PCAP_MAGIC_NS_SWAPPED 0x4d3cb2a1u

/** Only major version 2 of the classic format is accepted. */
#define RAWSOCK_PCAP_VERSION_MAJOR 2u

/* ───────────────  Status codes  ─────────────── */

typedef enum rawsock_pcap_status {
    RAWSOCK_PCAP_OK = 0,      /**< success */
    RAWSOCK_PCAP_EOF,         /**< clean end of file at a record boundary */
    RAWSOCK_PCAP_ERR_ARG,     /**< NULL reader / stream / buffer / record */
    RAWSOCK_PCAP_ERR_IO,      /**< stdio read error */
    RAWSOCK_PCAP_ERR_MAGIC,   /**< not a supported classic pcap file */
    RAWSOCK_PCAP_ERR_VERSION, /**< unsupported major version */
    RAWSOCK_PCAP_ERR_HDR,     /**< invalid global header field (snaplen == 0) */
    RAWSOCK_PCAP_ERR_TRUNC,   /**< file ended inside a header or a payload */
    RAWSOCK_PCAP_ERR_RECORD,  /**< inconsistent record lengths */
    RAWSOCK_PCAP_ERR_TOO_BIG, /**< snaplen/incl_len above the cap, or record
                                   larger than the caller's buffer */
    RAWSOCK_PCAP_ERR_STATE    /**< reader is closed or already failed */
} rawsock_pcap_status_t;

/* ───────────────  Reader  ─────────────── */

/**
 * Offline reader state. Zero-initialise it, or leave it untouched, and hand it
 * to rawsock_pcap_open(). The FILE* stays owned by the caller: this header
 * never closes it and never seeks it.
 *
 * All fields are informational after a successful open; treat them as
 * read-only.
 */
typedef struct rawsock_pcap_reader {
    FILE*    fp;            /**< caller-owned stream, NULL while closed */
    uint32_t snaplen;       /**< snaplen from the global header */
    uint32_t linktype;      /**< raw LINKTYPE / DLT value from the header */
    int32_t  thiszone;      /**< GMT-to-local correction, seconds (usually 0) */
    uint32_t sigfigs;       /**< timestamp accuracy, usually 0 */
    uint16_t version_major; /**< always 2 for accepted files */
    uint16_t version_minor; /**< recorded only, never validated */
    int      swapped;       /**< 1 when the file byte order differs from host */
    int      nano;          /**< 1 when timestamps carry nanoseconds */
    int      eof;           /**< 1 once a clean EOF has been reported */
    int      failed;        /**< 1 once a fatal error poisoned the reader */
    rawsock_pcap_status_t status; /**< status of the last open()/next() call */
} rawsock_pcap_reader_t;

/**
 * One record read from the file. `data` points at the caller's buffer and is
 * only valid until that buffer is reused. Untouched when a call returns
 * anything other than RAWSOCK_PCAP_OK.
 */
typedef struct rawsock_pcap_rec {
    uint64_t    ts_sec;    /**< seconds since the epoch, as stored */
    uint32_t    ts_subsec; /**< microseconds, or nanoseconds if reader.nano */
    uint32_t    incl_len;  /**< bytes stored in the file and copied to `data` */
    uint32_t    orig_len;  /**< original on-wire length; may exceed incl_len */
    const void* data;      /**< == the caller's buffer, never owned here */
} rawsock_pcap_rec_t;

/* ───────────────  Byte-order helpers  ─────────────── */

static inline uint16_t rawsock_pcap_swap16(uint16_t v)
{
    return (uint16_t)((uint16_t)(v << 8) | (uint16_t)(v >> 8));
}

static inline uint32_t rawsock_pcap_swap32(uint32_t v)
{
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8)  | ((v & 0xFF000000u) >> 24);
}

/** Read a host-order uint32_t from raw bytes; `swap` fixes a foreign file. */
static inline uint32_t rawsock_pcap_load32(const unsigned char* p, int swap)
{
    uint32_t v;
    memcpy(&v, p, sizeof v);
    return swap ? rawsock_pcap_swap32(v) : v;
}

/** Read a host-order uint16_t from raw bytes; `swap` fixes a foreign file. */
static inline uint16_t rawsock_pcap_load16(const unsigned char* p, int swap)
{
    uint16_t v;
    memcpy(&v, p, sizeof v);
    return swap ? rawsock_pcap_swap16(v) : v;
}

/* ───────────────  API  ─────────────── */

/**
 * Read and validate the 24-byte global header from the current position of
 * `fp`. On success the reader is ready for rawsock_pcap_next().
 *
 * @return RAWSOCK_PCAP_OK, or ERR_ARG (NULL argument), ERR_IO, ERR_TRUNC
 *         (fewer than 24 bytes), ERR_MAGIC (unsupported magic; PCAPNG
 *         included), ERR_VERSION (major != 2), ERR_HDR (snaplen == 0) or
 *         ERR_TOO_BIG (snaplen > RAWSOCK_PCAP_MAX_SNAPLEN).
 *         On any failure the reader is left closed and unusable.
 */
static inline rawsock_pcap_status_t rawsock_pcap_open(rawsock_pcap_reader_t* r,
                                                      FILE* fp)
{
    unsigned char gh[RAWSOCK_PCAP_GLOBAL_HDR_LEN];
    size_t got;
    uint32_t magic, thiszone, sigfigs, snaplen, linktype;
    uint16_t vmaj, vmin;
    int swapped, nano;
    rawsock_pcap_status_t st;

    if (!r || !fp) return RAWSOCK_PCAP_ERR_ARG;

    memset(r, 0, sizeof(*r));

    got = fread(gh, 1, sizeof gh, fp);
    if (got < 4u) {                       /* not even a full magic */
        st = ferror(fp) ? RAWSOCK_PCAP_ERR_IO : RAWSOCK_PCAP_ERR_TRUNC;
        r->status = st;
        return st;
    }

    magic = rawsock_pcap_load32(gh, 0);
    if (magic == RAWSOCK_PCAP_MAGIC_US) {
        swapped = 0; nano = 0;
    } else if (magic == RAWSOCK_PCAP_MAGIC_US_SWAPPED) {
        swapped = 1; nano = 0;
    } else if (magic == RAWSOCK_PCAP_MAGIC_NS) {
        swapped = 0; nano = 1;
    } else if (magic == RAWSOCK_PCAP_MAGIC_NS_SWAPPED) {
        swapped = 1; nano = 1;
    } else {
        r->status = RAWSOCK_PCAP_ERR_MAGIC;
        return r->status;
    }

    if (got < sizeof gh) {                /* magic was fine, header is not */
        st = ferror(fp) ? RAWSOCK_PCAP_ERR_IO : RAWSOCK_PCAP_ERR_TRUNC;
        r->status = st;
        return st;
    }

    vmaj     = rawsock_pcap_load16(gh + 4,  swapped);
    vmin     = rawsock_pcap_load16(gh + 6,  swapped);
    thiszone = rawsock_pcap_load32(gh + 8,  swapped);
    sigfigs  = rawsock_pcap_load32(gh + 12, swapped);
    snaplen  = rawsock_pcap_load32(gh + 16, swapped);
    linktype = rawsock_pcap_load32(gh + 20, swapped);

    if (vmaj != RAWSOCK_PCAP_VERSION_MAJOR) {
        r->status = RAWSOCK_PCAP_ERR_VERSION;
        return r->status;
    }
    if (snaplen == 0u) {
        r->status = RAWSOCK_PCAP_ERR_HDR;
        return r->status;
    }
    if (snaplen > RAWSOCK_PCAP_MAX_SNAPLEN) {
        r->status = RAWSOCK_PCAP_ERR_TOO_BIG;
        return r->status;
    }

    r->fp            = fp;
    r->swapped       = swapped;
    r->nano          = nano;
    r->version_major = vmaj;
    r->version_minor = vmin;
    r->thiszone      = (int32_t)thiszone;
    r->sigfigs       = sigfigs;
    r->snaplen       = snaplen;
    r->linktype      = linktype;
    r->status        = RAWSOCK_PCAP_OK;
    return RAWSOCK_PCAP_OK;
}

/**
 * Read the next record into `buf`.
 *
 * @param r       reader opened by rawsock_pcap_open()
 * @param buf     caller-owned destination for the captured bytes
 * @param buf_len size of `buf`; a record larger than this fails the reader
 * @param rec     receives the record metadata; untouched on any failure
 *
 * @return RAWSOCK_PCAP_OK (record available), RAWSOCK_PCAP_EOF (clean end of
 *         file, sticky), RAWSOCK_PCAP_ERR_ARG (NULL argument, reader
 *         untouched), RAWSOCK_PCAP_ERR_STATE (reader closed or already
 *         failed), RAWSOCK_PCAP_ERR_IO, RAWSOCK_PCAP_ERR_TRUNC (file ended
 *         inside the record header or payload), RAWSOCK_PCAP_ERR_RECORD
 *         (incl_len > snaplen or incl_len > orig_len) or
 *         RAWSOCK_PCAP_ERR_TOO_BIG (incl_len above RAWSOCK_PCAP_MAX_SNAPLEN or
 *         above buf_len). Every status except OK/EOF/ARG/STATE poisons the
 *         reader: later calls return RAWSOCK_PCAP_ERR_STATE.
 */
static inline rawsock_pcap_status_t rawsock_pcap_next(rawsock_pcap_reader_t* r,
                                                      void* buf, size_t buf_len,
                                                      rawsock_pcap_rec_t* rec)
{
    unsigned char rh[RAWSOCK_PCAP_RECORD_HDR_LEN];
    size_t got;
    uint32_t ts_sec, ts_subsec, incl_len, orig_len;
    rawsock_pcap_status_t st;

    if (!r || !buf || !rec) return RAWSOCK_PCAP_ERR_ARG;
    if (!r->fp || r->failed) return RAWSOCK_PCAP_ERR_STATE;
    if (r->eof) {
        r->status = RAWSOCK_PCAP_EOF;
        return RAWSOCK_PCAP_EOF;
    }

    got = fread(rh, 1, sizeof rh, r->fp);
    if (got == 0u) {                      /* clean record boundary */
        if (ferror(r->fp)) {
            st = RAWSOCK_PCAP_ERR_IO;
            r->failed = 1;
        } else {
            st = RAWSOCK_PCAP_EOF;
            r->eof = 1;
        }
        r->status = st;
        return st;
    }
    if (got < sizeof rh) {
        st = ferror(r->fp) ? RAWSOCK_PCAP_ERR_IO : RAWSOCK_PCAP_ERR_TRUNC;
        r->failed = 1;
        r->status = st;
        return st;
    }

    ts_sec   = rawsock_pcap_load32(rh + 0,  r->swapped);
    ts_subsec= rawsock_pcap_load32(rh + 4,  r->swapped);
    incl_len = rawsock_pcap_load32(rh + 8,  r->swapped);
    orig_len = rawsock_pcap_load32(rh + 12, r->swapped);

    if (incl_len > RAWSOCK_PCAP_MAX_SNAPLEN) {
        st = RAWSOCK_PCAP_ERR_TOO_BIG;
    } else if (incl_len > r->snaplen || incl_len > orig_len) {
        st = RAWSOCK_PCAP_ERR_RECORD;
    } else if ((size_t)incl_len > buf_len) {
        st = RAWSOCK_PCAP_ERR_TOO_BIG;
    } else {
        st = RAWSOCK_PCAP_OK;
    }

    if (st == RAWSOCK_PCAP_OK && incl_len > 0u) {
        got = fread(buf, 1, (size_t)incl_len, r->fp);
        if (got < (size_t)incl_len)
            st = ferror(r->fp) ? RAWSOCK_PCAP_ERR_IO : RAWSOCK_PCAP_ERR_TRUNC;
    }

    if (st != RAWSOCK_PCAP_OK) {
        r->failed = 1;
        r->status = st;
        return st;
    }

    rec->ts_sec    = (uint64_t)ts_sec;
    rec->ts_subsec = ts_subsec;
    rec->incl_len  = incl_len;
    rec->orig_len  = orig_len;
    rec->data      = buf;
    r->status      = RAWSOCK_PCAP_OK;
    return RAWSOCK_PCAP_OK;
}

/**
 * Reset the reader. The caller's FILE* is left open and untouched; closing the
 * stream is the caller's job.
 */
static inline void rawsock_pcap_close(rawsock_pcap_reader_t* r)
{
    if (r) memset(r, 0, sizeof(*r));
}

/** Human-readable, static, never-NULL description of a status code. */
static inline const char* rawsock_pcap_strerror(rawsock_pcap_status_t s)
{
    switch (s) {
        case RAWSOCK_PCAP_OK:          return "Success";
        case RAWSOCK_PCAP_EOF:         return "End of pcap file";
        case RAWSOCK_PCAP_ERR_ARG:     return "Invalid argument";
        case RAWSOCK_PCAP_ERR_IO:      return "Stream read error";
        case RAWSOCK_PCAP_ERR_MAGIC:   return "Not a supported classic pcap file";
        case RAWSOCK_PCAP_ERR_VERSION: return "Unsupported pcap version";
        case RAWSOCK_PCAP_ERR_HDR:     return "Invalid pcap global header";
        case RAWSOCK_PCAP_ERR_TRUNC:   return "Truncated pcap file";
        case RAWSOCK_PCAP_ERR_RECORD:  return "Inconsistent pcap record lengths";
        case RAWSOCK_PCAP_ERR_TOO_BIG: return "Record or snaplen exceeds the supported maximum";
        case RAWSOCK_PCAP_ERR_STATE:   return "Pcap reader is closed or has failed";
        default:                       return "Unknown pcap status";
    }
}

/**
 * Convert a record timestamp to nanoseconds since the epoch, honouring the
 * file's microsecond/nanosecond resolution. Pure metadata arithmetic; the
 * record bytes are never touched.
 *
 * @return nanoseconds, saturating at UINT64_MAX for absurd timestamps, or 0 if
 *         either argument is NULL.
 */
static inline uint64_t rawsock_pcap_ts_ns(const rawsock_pcap_reader_t* r,
                                          const rawsock_pcap_rec_t* rec)
{
    uint64_t sub, max;

    if (!r || !rec) return 0;

    max = ~(uint64_t)0;
    sub = (uint64_t)rec->ts_subsec;
    if (!r->nano) {
        if (sub > max / 1000u) return max;
        sub *= 1000u;
    }
    if (rec->ts_sec > (max - sub) / 1000000000u) return max;
    return rec->ts_sec * 1000000000u + sub;
}

#endif /* RAWSOCK_PCAP_H */
