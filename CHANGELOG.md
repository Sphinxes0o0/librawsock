# Changelog

## 0.3.0 — Unreleased

- Added per-handle I/O counters and a runtime version query.
- Added optional standalone headers for local interface metadata and offline classic PCAP reading.
- Added a CMake interface target, installable package configuration and offline tests.
- Expanded CI to cover C++11, documentation snippets, installation, ASan and UBSan.
- Fixed error reporting during socket setup and support for strict C builds where the monotonic clock API is hidden.
- Fixed handling of independent optional payload outputs and validated address widths in the pseudo-header checksum helper.
- `rawsock_cksum(NULL, len)` with a non-zero length now returns `0` instead of dereferencing the pointer. A zero length still returns `0xffff`.

### Migration

- Rebuild all translation units together. The public `rawsock_t` layout changed to hold counters. Do not mix old and new objects.
- `rawsock_set_timeout()` now disables a timeout when given zero. Use a negative argument to leave that direction unchanged. Updates are sequential, with no rollback.
- On Linux, IPv4 `IPPROTO_RAW` is not an all-protocol receive mode. Use an explicit supported protocol.

The supported source baseline is C99 or C++11 on Linux and macOS. Before 1.0, minor versions may change data layouts or behavior. Patch releases should preserve the public source API.
