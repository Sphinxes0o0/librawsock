/**
 * @file offline_stats_test.c
 * @brief Offline, deterministic checks for the version macros and the
 *        per-handle I/O counters.
 *
 * No privileged/raw sockets and no network traffic: every handle simply wraps
 * one end of a local AF_UNIX socketpair, so the whole suite runs unprivileged.
 */

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RAWSOCK_IMPLEMENTATION
#include "../rawsock.h"

/* ─── helpers ─── */

static rawsock_t make_handle(int fd, int af)
{
    rawsock_t s;
    memset(&s, 0, sizeof(s));
    s.fd = fd;
    s.af = af;
    s.proto = 0;
    s.last_err = RSE_OK;
    s.last_errno = 0;
    return s;
}

static rawsock_stats_t snapshot_of(const rawsock_t* s)
{
    rawsock_stats_t st;
    memset(&st, 0xAB, sizeof(st)); /* a successful snapshot must overwrite this */
    assert(rawsock_stats_snapshot(s, &st) == 0);
    return st;
}

static void assert_stats(const rawsock_stats_t* st,
                         uint64_t send_ok, uint64_t recv_ok,
                         uint64_t bytes_sent, uint64_t bytes_recv,
                         uint64_t send_fail, uint64_t recv_fail,
                         uint64_t timeouts)
{
    assert(st->send_ok == send_ok);
    assert(st->recv_ok == recv_ok);
    assert(st->bytes_sent == bytes_sent);
    assert(st->bytes_recv == bytes_recv);
    assert(st->send_fail == send_fail);
    assert(st->recv_fail == recv_fail);
    assert(st->timeouts == timeouts);
}

/* ─── version ─── */

static void test_version(void)
{
    char expected[32];

    assert(RAWSOCK_VERSION_MAJOR == 0);
    assert(RAWSOCK_VERSION_MINOR == 4);
    assert(RAWSOCK_VERSION_PATCH == 0);
    assert(RAWSOCK_VERSION ==
           (RAWSOCK_VERSION_MAJOR * 10000 + RAWSOCK_VERSION_MINOR * 100 + RAWSOCK_VERSION_PATCH));
    assert(RAWSOCK_VERSION == 400);
    assert(strcmp(RAWSOCK_VERSION_STRING, "0.4.0") == 0);

    const char* v = rawsock_version();
    assert(v != NULL);
    assert(strcmp(v, RAWSOCK_VERSION_STRING) == 0);

    snprintf(expected, sizeof(expected), "%d.%d.%d",
             RAWSOCK_VERSION_MAJOR, RAWSOCK_VERSION_MINOR, RAWSOCK_VERSION_PATCH);
    assert(strcmp(v, expected) == 0);
}

/* ─── snapshot / reset contract ─── */

static void test_snapshot_and_reset_contract(void)
{
    int sv[2];
    rawsock_stats_t st;
    rawsock_stats_t again;
    unsigned char probe[sizeof(rawsock_stats_t)];
    size_t i;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    rawsock_t s = make_handle(sv[0], AF_INET);

    /* A fresh handle reports zeroed counters. */
    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 0, 0, 0);

    /* Invalid arguments are rejected without writing through `out`. */
    memset(&st, 0xAB, sizeof(st));
    assert(rawsock_stats_snapshot(NULL, &st) == -1);
    assert(rawsock_stats_snapshot(&s, NULL) == -1);
    memcpy(probe, &st, sizeof(probe));
    for (i = 0; i < sizeof(probe); i++) assert(probe[i] == 0xAB);

    /* Reset on a NULL handle reports the usual invalid-argument error. */
    assert(rawsock_stats_reset(NULL) == -1);
    assert(rawsock_last_err(NULL) == RSE_INVAL);
    assert(rawsock_last_errno(NULL) == EINVAL);

    /* Snapshot copies the counters verbatim and does not consume them. */
    s.stats.send_ok = 3;
    s.stats.recv_ok = 4;
    s.stats.bytes_sent = 5;
    s.stats.bytes_recv = 6;
    s.stats.send_fail = 7;
    s.stats.recv_fail = 8;
    s.stats.timeouts = 9;
    st = snapshot_of(&s);
    again = snapshot_of(&s);
    assert_stats(&st, 3, 4, 5, 6, 7, 8, 9);
    assert(memcmp(&st, &again, sizeof(st)) == 0);

    /* Reset zeroes the counters and leaves the error state alone. */
    s.last_err = RSE_RECV;
    s.last_errno = ECONNRESET;
    assert(rawsock_stats_reset(&s) == 0);
    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 0, 0, 0);
    assert(rawsock_last_err(&s) == RSE_RECV);
    assert(rawsock_last_errno(&s) == ECONNRESET);

    close(sv[0]);
    close(sv[1]);
}

/* ─── receive path ─── */

static void test_recv_success_counters(void)
{
    static const uint8_t payload[5] = {0x01, 0x02, 0x03, 0x04, 0x05};
    int sv[2];
    uint8_t buf[64];
    rawsock_stats_t st;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    rawsock_t s = make_handle(sv[0], AF_INET);

    assert(write(sv[1], payload, sizeof(payload)) == (ssize_t)sizeof(payload));
    ssize_t n = rawsock_recv(&s, buf, sizeof(buf));
    assert(n == (ssize_t)sizeof(payload));
    assert(memcmp(buf, payload, sizeof(payload)) == 0);
    assert(rawsock_last_err(&s) == RSE_OK);

    st = snapshot_of(&s);
    assert_stats(&st, 0, 1, 0, sizeof(payload), 0, 0, 0);

    /* A second datagram accumulates on top of the first. */
    assert(write(sv[1], payload, sizeof(payload)) == (ssize_t)sizeof(payload));
    n = rawsock_recv(&s, buf, sizeof(buf));
    assert(n == (ssize_t)sizeof(payload));

    st = snapshot_of(&s);
    assert_stats(&st, 0, 2, 0, 2 * (uint64_t)sizeof(payload), 0, 0, 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_recv_auto_counts_once(void)
{
    /* IPv4 (192.168.1.10 -> 8.8.8.8, proto UDP) + 8 byte UDP header. */
    static const uint8_t pkt[28] = {
        0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00,
        0x40, 0x11, 0x00, 0x00, 192, 168, 1, 10,
        8, 8, 8, 8,
        0x1f, 0x90, 0x00, 0x35, 0x00, 0x08, 0x12, 0x34
    };
    int sv[2];
    uint8_t buf[128];
    rawsock_pkt_t info;
    rawsock_stats_t st;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    rawsock_t s = make_handle(sv[0], AF_INET);

    assert(write(sv[1], pkt, sizeof(pkt)) == (ssize_t)sizeof(pkt));
    memset(&info, 0, sizeof(info));
    ssize_t n = rawsock_recv_auto(&s, buf, sizeof(buf), &info);
    assert(n == (ssize_t)sizeof(pkt));
    assert(info.pkt_len == sizeof(pkt));
    assert(info.ip_ver == 4);
    assert(info.protocol == IPPROTO_UDP);
    assert(info.l4_parsed == 1);

    /* Exactly one call -> exactly one success, no double counting. */
    st = snapshot_of(&s);
    assert_stats(&st, 0, 1, 0, sizeof(pkt), 0, 0, 0);

    /* A NULL info pointer keeps both the parsing and the counting contract. */
    assert(write(sv[1], pkt, sizeof(pkt)) == (ssize_t)sizeof(pkt));
    n = rawsock_recv_auto(&s, buf, sizeof(buf), NULL);
    assert(n == (ssize_t)sizeof(pkt));

    st = snapshot_of(&s);
    assert_stats(&st, 0, 2, 0, 2 * (uint64_t)sizeof(pkt), 0, 0, 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_timeout_counters(void)
{
    int sv[2];
    uint8_t buf[16];
    rawsock_stats_t st;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    rawsock_t s = make_handle(sv[0], AF_INET);
    assert(rawsock_set_timeout(&s, 20, -1) == 0);

    /* Nothing queued: the receive times out and is counted once. */
    ssize_t n = rawsock_recv(&s, buf, sizeof(buf));
    assert(n == -1);
    assert(rawsock_last_err(&s) == RSE_TIMEOUT);

    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 0, 1, 1);

    /* recv_auto shares the same classification. */
    n = rawsock_recv_auto(&s, buf, sizeof(buf), NULL);
    assert(n == -1);
    assert(rawsock_last_err(&s) == RSE_TIMEOUT);

    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 0, 2, 2);

    close(sv[0]);
    close(sv[1]);
}

/* ─── failure paths ─── */

static void test_failure_counters(void)
{
    static const uint8_t payload[4] = {0xde, 0xad, 0xbe, 0xef};
    int sv[2];
    uint8_t buf[16];
    rawsock_stats_t st;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    rawsock_t s = make_handle(sv[0], AF_INET);

    /* Invalid arguments count as failures, never as timeouts. */
    assert(rawsock_recv(&s, NULL, 0) == -1);
    assert(rawsock_last_err(&s) == RSE_INVAL);
    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 0, 1, 0);

    assert(rawsock_recv_auto(&s, NULL, 0, NULL) == -1);
    assert(rawsock_last_err(&s) == RSE_INVAL);
    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 0, 2, 0);

    assert(rawsock_send(&s, NULL, 0, "127.0.0.1") == -1);
    assert(rawsock_last_err(&s) == RSE_INVAL);
    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 1, 2, 0);

    /* A malformed destination is rejected before any syscall. */
    assert(rawsock_send(&s, payload, sizeof(payload), "not-an-ip") == -1);
    assert(rawsock_last_err(&s) == RSE_INVAL);
    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 2, 2, 0);

    /* An address family the handle does not support fails the same way. */
    rawsock_t unsupported = make_handle(sv[0], AF_UNIX);
    assert(rawsock_send(&unsupported, payload, sizeof(payload), "127.0.0.1") == -1);
    assert(rawsock_last_err(&unsupported) == RSE_INVAL);
    st = snapshot_of(&unsupported);
    assert_stats(&st, 0, 0, 0, 0, 1, 0, 0);

    /* A NULL handle cannot be counted, but must not crash either. */
    assert(rawsock_send(NULL, payload, sizeof(payload), "127.0.0.1") == -1);
    assert(rawsock_recv(NULL, buf, sizeof(buf)) == -1);
    assert(rawsock_recv_auto(NULL, buf, sizeof(buf), NULL) == -1);
    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 2, 2, 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_send_failure_delivers_nothing(void)
{
    static const uint8_t payload[4] = {0x01, 0x02, 0x03, 0x04};
    int sv[2];
    uint8_t buf[16];
    rawsock_stats_t st;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    rawsock_t s = make_handle(sv[0], AF_INET);

    /* An AF_UNIX descriptor refuses an AF_INET destination: pure failure. */
    ssize_t n = rawsock_send(&s, payload, sizeof(payload), "127.0.0.1");
    assert(n == -1);
    assert(rawsock_last_err(&s) != RSE_OK);

    st = snapshot_of(&s);
    assert_stats(&st, 0, 0, 0, 0, 1, 0, 0);

    /* Bookkeeping must not have delivered anything to the peer. */
    assert(recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT) == -1);
    assert(errno == EAGAIN || errno == EWOULDBLOCK);

    close(sv[0]);
    close(sv[1]);
}

/* A successful rawsock_send needs an AF_INET/AF_INET6 destination, which no
 * offline socketpair can provide, so drive the very bookkeeping helper the send
 * path uses and pin down its contract instead. */
static void test_send_success_accounting(void)
{
    rawsock_t s;
    rawsock_stats_t st;

    memset(&s, 0, sizeof(s));
    s.fd = -1;

    rawsock_stats_ok(&s, 1, 42);
    rawsock_stats_ok(&s, 1, 8);
    rawsock_stats_fail(&s, 1, 0);
    rawsock_stats_fail(&s, 1, 1);

    st = snapshot_of(&s);
    assert_stats(&st, 2, 0, 50, 0, 2, 0, 1);

    /* NULL handles are ignored rather than dereferenced. */
    rawsock_stats_ok(NULL, 1, 1);
    rawsock_stats_fail(NULL, 0, 1);
    st = snapshot_of(&s);
    assert_stats(&st, 2, 0, 50, 0, 2, 0, 1);
}

/* ─── isolation ─── */

static void test_counters_are_per_handle(void)
{
    static const uint8_t payload[3] = {0xaa, 0xbb, 0xcc};
    int a[2];
    int b[2];
    uint8_t buf[16];
    rawsock_stats_t st;

    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, a) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, b) == 0);
    rawsock_t sa = make_handle(a[0], AF_INET);
    rawsock_t sb = make_handle(b[0], AF_INET);

    assert(write(a[1], payload, sizeof(payload)) == (ssize_t)sizeof(payload));
    assert(rawsock_recv(&sa, buf, sizeof(buf)) == (ssize_t)sizeof(payload));

    st = snapshot_of(&sa);
    assert_stats(&st, 0, 1, 0, sizeof(payload), 0, 0, 0);

    /* The untouched handle keeps its own zeroed counters. */
    st = snapshot_of(&sb);
    assert_stats(&st, 0, 0, 0, 0, 0, 0, 0);

    /* Resetting one handle leaves the other alone. */
    assert(rawsock_stats_reset(&sa) == 0);
    st = snapshot_of(&sa);
    assert_stats(&st, 0, 0, 0, 0, 0, 0, 0);

    assert(write(b[1], payload, sizeof(payload)) == (ssize_t)sizeof(payload));
    assert(rawsock_recv(&sb, buf, sizeof(buf)) == (ssize_t)sizeof(payload));
    st = snapshot_of(&sb);
    assert_stats(&st, 0, 1, 0, sizeof(payload), 0, 0, 0);

    close(a[0]);
    close(a[1]);
    close(b[0]);
    close(b[1]);
}

int main(void)
{
    test_version();
    test_snapshot_and_reset_contract();
    test_recv_success_counters();
    test_recv_auto_counts_once();
    test_timeout_counters();
    test_failure_counters();
    test_send_failure_delivers_nothing();
    test_send_success_accounting();
    test_counters_are_per_handle();

    puts("offline_stats_test: all checks passed");
    return 0;
}
