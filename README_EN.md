# RawSock

[简体中文](README.md) · [Changelog](CHANGELOG.md)

RawSock is a C99 single-header library with a C++11 wrapper. The core depends on system headers only. Linux and macOS expose different socket options; availability depends on the platform, privileges and protocol.

## Try it offline

Copy `rawsock.h` into your include path. Define `RAWSOCK_IMPLEMENTATION` in exactly one source file per executable. Other source files include the header without the macro.

```c
#define RAWSOCK_IMPLEMENTATION
#include "rawsock.h"
#include <stdio.h>

int main(void) {
    unsigned char bytes[16];
    char text[46];
    if (rawsock_pton("2001:db8::1", AF_INET6, bytes, sizeof bytes) != 0) return 1;
    if (rawsock_ntop(bytes, AF_INET6, text, sizeof text) != 0) return 1;
    printf("RawSock %s: %s\n", rawsock_version(), text);
    return 0;
}
```

Compile with `cc -std=c99 example.c -o example`. This example needs no elevated permissions. For C++, include `rawsock.hpp` alongside `rawsock.h`. `rawsock::socket` owns its handle, supports moves, and reports failures through `rawsock::error`.

## Build and install

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
(cd build && ctest --output-on-failure)
cmake --install build --prefix "$PWD/install"
```

Use `-DCMAKE_PREFIX_PATH=/absolute/path/to/install` when configuring a downstream project:

```cmake
find_package(rawsock 0.3 CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE rawsock::rawsock)
```

The same interface target is available via `add_subdirectory` or CMake `FetchContent`. Linking the interface target provides include paths; your application still supplies the implementation definition.

## Counters and optional modules

`rawsock_stats_snapshot(handle, &stats)` copies `rawsock_stats_t` without resetting it. `rawsock_stats_reset(handle)` clears it. Successful call and byte counts are separate from failures; timeouts are a subset of failures. C++ exposes `rawsock::version()`, `socket::stats()` and `socket::reset_stats()`. Recompile all translation units when upgrading: the handle size has changed.

The three standalone headers need no implementation macro or extra libraries:

- `rawsock_if.h`: pass a local name and `rawsock_if_info_t` to `rawsock_if_query(name, &info)`. On success the result contains the interface index, MTU, and up/running flags. On failure check `errno`.
- `rawsock_proto.h`: optional parsers for ARP (`rawsock_proto_arp_parse`), ICMPv6 (`rawsock_proto_icmp6_parse`), IGMP (`rawsock_proto_igmp_parse`) and DNS (`rawsock_proto_dns_parse_header`, `rawsock_proto_dns_read_name`, `rawsock_proto_dns_iter_*`). They return `0` on success and `-1` on failure, report a reason through `rawsock_proto_err_t`, and leave their outputs untouched on failure.
- `rawsock_pcap.h`: call `rawsock_pcap_open(&reader, fp)` with a caller-owned binary stream and `rawsock_pcap_reader_t`. Read into a caller-owned buffer with `rawsock_pcap_next(&reader, buf, sizeof buf, &rec)`. Inspect `rawsock_pcap_rec_t` only on `RAWSOCK_PCAP_OK`; `RAWSOCK_PCAP_EOF` signals a clean end. The data pointer is valid until the buffer is reused. `rawsock_pcap_close(&reader)` leaves the stream open. Both byte orders and microsecond/nanosecond classic PCAP are supported; PCAPNG is excluded.

`rawsock_parse_ip6_ext()` walks the IPv6 extension header chain (Hop-by-Hop, Routing, Destination Options, AH, Fragment) and skips at most `RAWSOCK_IP6_EXT_MAX` headers. It returns `-1` for ESP, Mobility, HIP, Shim6, non-first fragments and illegal lengths. `rawsock_recv_auto()` uses it for IPv6 packets.

## Behavior and limits

- Raw sockets require OS permission. The offline tests use local resources and need no raw socket privileges.
- The default IPv4 configuration uses `IPPROTO_RAW` for user-supplied headers. On Linux this cannot receive every IP protocol. Select a specific protocol for receiving.
- A successful `rawsock_recv_auto()` does not guarantee transport metadata. Check `l4_parsed` before reading the union. IPv6 extension headers that cannot be walked safely leave the transport header unparsed.
- Query `rawsock_last_err(NULL)` and `rawsock_last_errno(NULL)` immediately after an open failure. Use the handle for subsequent operation errors. Calls that depend on process-wide error state need external synchronization.
- `rawsock_set_timeout()` uses milliseconds. Zero disables a timeout, and a negative value preserves it. Receive settings are applied first; a subsequent send-setting failure does not undo them.
- Use `rawsock_close()` for C handles. `RAWSOCK_AUTO_CLOSE` requires GCC or Clang cleanup support. Do not share a handle across threads without synchronization.

## Releases

Maintainers can push a `vMAJOR.MINOR.PATCH` tag matching `rawsock_version()` after review. The tag workflow tests the commit before creating a GitHub release with a source archive and SHA-256 checksum. No release is created by ordinary branch pushes.

## License

[MIT License](LICENSE). The full text is in the `LICENSE` file at the repository root.
