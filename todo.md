# RawSock TODO

## Protocol Parsing

- [x] ARP — `rawsock_proto_arp_parse` in `rawsock_proto.h`
- [x] ICMPv6 — `rawsock_proto_icmp6_parse` in `rawsock_proto.h`
- [x] IGMP — `rawsock_proto_igmp_parse` in `rawsock_proto.h`
- [x] DNS — header, name and bounded walker in `rawsock_proto.h`
- [x] IPv6 extension header chain — `rawsock_parse_ip6_ext` in `rawsock.h`

## Examples

- [x] arp_scan.cpp - ARP discovery scanner
- [x] ping_sweep.cpp - ICMP ping sweep
- [x] arp_monitor.cpp - ARP spoofing detector
- [x] packet_logger.cpp - Packet capture logger
- [x] simple_capture.cpp - Basic C++ capture
- [x] simple_send.cpp - Basic C++ send
