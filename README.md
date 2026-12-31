# RawSock — Lightweight Single-Header Raw Socket Library

[English](README_EN.md) · [更新与迁移说明](CHANGELOG.md)

一个简洁、高效、单头文件的 C 语言原始套接字库。

## 特性

- **单头文件** — 只需 `rawsock.h`，通过 `#define RAWSOCK_IMPLEMENTATION` 引入实现
- **分层 API** — Core / Helpers / Protocol Parsers / High-level，按需使用
- **统一错误处理** — `rawsock_last_err()` + `rawsock_strerror()`，清晰可控
- **自动释放** — `RAWSOCK_AUTO_CLOSE` 使用 GCC/Clang 的 `cleanup` 扩展，其他编译器需要显式调用 `rawsock_close()`
- **自动解析** — `rawsock_recv_auto()` 尝试解析 IP 和传输层头部，并会跳过受支持的 IPv6 扩展头。请检查 `l4_parsed`
- **零依赖** — 仅使用标准 POSIX / Linux 系统库

## 快速开始

### 1. 复制头文件

将 `rawsock.h` 复制到你的项目中。

### 2. 在一个 .c 文件中定义实现

```c
#define RAWSOCK_IMPLEMENTATION
#include "rawsock.h"
```

### 3. 在其他文件中正常包含

```c
#include "rawsock.h"
```

### 4. 编译运行

```bash
gcc -o myprogram myprogram.c
sudo ./myprogram    # raw socket 需要 root/CAP_NET_RAW
```

### CMake 集成

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
(cd build && ctest --output-on-failure)
cmake --install build --prefix "$PWD/install"
```

在使用方项目配置时传入 `-DCMAKE_PREFIX_PATH=/绝对路径/install`：

```cmake
find_package(rawsock 0.3 CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE rawsock::rawsock)
```

通过 `add_subdirectory` 或 `FetchContent` 引入源码时可直接使用同名目标。它负责提供头文件路径，应用中仍需在一个源文件中定义 `RAWSOCK_IMPLEMENTATION`。

## 版本、统计与可选模块

`rawsock_version()` 返回版本字符串，编译期可使用 `RAWSOCK_VERSION_STRING`。本次新增计数器改变了 `rawsock_t` 的大小，升级后请重新编译所有引用它的代码。

- `rawsock_stats_snapshot(sock, &stats)` 读取 `rawsock_stats_t`，`rawsock_stats_reset(sock)` 清零。`send_ok`、`recv_ok` 统计成功调用，`bytes_sent`、`bytes_recv` 统计字节数。`timeouts` 是 `send_fail`、`recv_fail` 中超时的次数。多线程共用句柄需自行同步。
- C++ 使用 `rawsock::version()`、`sock.stats()` 和 `sock.reset_stats()`。
- `rawsock_if.h`：`rawsock_if_query("lo", &info)` 查询本机指定接口，macOS 回环接口用 `lo0`。`rawsock_if_info_t` 包含 `index`、`mtu`、`up`、`running`，失败返回 `-1` 并设置 `errno`。接口状态不能证明外网可达。
- `rawsock_pcap.h`：以 `rb` 打开经典 PCAP 文件，依次调用 `rawsock_pcap_open(&reader, fp)` 和 `rawsock_pcap_next(&reader, buf, sizeof buf, &rec)`。返回 `RAWSOCK_PCAP_OK` 时，`rec.data` 指向调用方缓冲区；`RAWSOCK_PCAP_EOF` 表示正常结束。其他错误用 `rawsock_pcap_strerror()` 查询。`rawsock_pcap_close()` 不关闭 `fp`，调用方负责 `fclose()`。支持两种字节序和微秒、纳秒时间戳，不支持 PCAPNG。

- `rawsock_proto.h`：解析 ARP（`rawsock_proto_arp_parse`）、ICMPv6（`rawsock_proto_icmp6_parse`）、IGMP（`rawsock_proto_igmp_parse`）和 DNS（`rawsock_proto_dns_parse_header`、`rawsock_proto_dns_read_name`、`rawsock_proto_dns_iter_*`）。解析成功返回 `0`，失败返回 `-1` 并通过 `rawsock_proto_err_t` 说明原因，可用 `rawsock_proto_strerror()` 查询。失败时不修改输出参数。
- `rawsock_parse_ip6_ext()` 遍历 IPv6 扩展头链（Hop-by-Hop、Routing、Destination Options、AH、Fragment），最多跳过 `RAWSOCK_IP6_EXT_MAX` 个；遇到 ESP、Mobility、HIP、Shim6、非首片或非法长度时返回 `-1`。`rawsock_recv_auto()` 对 IPv6 报文使用它。

三个可选头文件可独立使用，无须定义实现宏，也不依赖 libpcap。

## API 分层设计

| 层级 | 函数 | 用途 |
|------|------|------|
| **L0 Core** | `rawsock_open/close/send/recv` | 核心 socket 操作 |
| **L1 Helpers** | `rawsock_bind_iface/set_timeout/pton/ntop` | 常用辅助功能 |
| **L2 Parsers** | `rawsock_parse_ip4/ip6/tcp/udp/icmp` | 协议头解析 |
| **L2 Checksum** | `rawsock_cksum/cksum_pseudo` | 校验和计算 |
| **L3 Auto** | `rawsock_recv_auto` | 接收并尝试解析支持的协议头 |

## 示例代码

### 基础示例（Core API）

```c
#define RAWSOCK_IMPLEMENTATION
#include "rawsock.h"
#include <stdio.h>

int main(void) {
    if (!rawsock_has_caps()) {
        printf("需要 root 权限\n");
        return 1;
    }

    rawsock_cfg_t cfg = RAWSOCK_CFG_DEFAULT;
    cfg.protocol = IPPROTO_ICMP;

    RAWSOCK_AUTO_CLOSE rawsock_t* sock = rawsock_open(&cfg);
    if (!sock) {
        printf("创建失败: %s\n", rawsock_strerror(rawsock_last_err(NULL)));
        return 1;
    }

    uint8_t packet[64] = {0};
    // ... 构建 ICMP echo request ...
    rawsock_send(sock, packet, sizeof(packet), "8.8.8.8");

    uint8_t buf[1024];
    int n = rawsock_recv(sock, buf, sizeof(buf));
    if (n > 0) {
        printf("收到 %d 字节\n", n);
    }

    return 0;   /* sock 自动关闭 */
}
```

### 高级示例（Auto Parse）

```c
#define RAWSOCK_IMPLEMENTATION
#include "rawsock.h"
#include <stdio.h>

int main(void) {
    if (!rawsock_has_caps()) return 1;

    rawsock_cfg_t cfg = RAWSOCK_CFG_DEFAULT;
    cfg.protocol = IPPROTO_UDP;
    cfg.hdr_incl = false;
    cfg.rcv_timeout_ms = 1000;

    RAWSOCK_AUTO_CLOSE rawsock_t* sock = rawsock_open(&cfg);
    if (!sock) return 1;

    uint8_t buf[RAWSOCK_MAX_PACKET];
    rawsock_pkt_t info;

    for (int i = 0; i < 10; i++) {
        int n = rawsock_recv_auto(sock, buf, sizeof(buf), &info);
        if (n > 0 && info.l4_parsed) {
            printf("%s:%u -> %s:%u  %s  %zu bytes\n",
                   info.src_ip, info.src_port,
                   info.dst_ip, info.dst_port,
                   info.protocol == IPPROTO_TCP ? "TCP" :
                   info.protocol == IPPROTO_UDP ? "UDP" : "OTHER",
                   info.pkt_len);
        }
    }
    return 0;
}
```

### 手动解析示例

```c
rawsock_ip4_t ip;
const void* payload;
size_t payload_len;
if (rawsock_parse_ip4(buf, n, &ip, &payload, &payload_len) == 0) {
    printf("协议: %d, TTL: %d\n", ip.proto, ip.ttl);
    if (ip.proto == IPPROTO_TCP && payload_len >= RAWSOCK_TCP_HLEN) {
        rawsock_tcp_t tcp;
        rawsock_parse_tcp(payload, payload_len, &tcp);
        printf("端口: %d -> %d\n", tcp.src_port, tcp.dst_port);
    }
}
```

## 错误处理

`rawsock_open()` 失败时返回 `NULL`，用 `NULL` 查询打开失败的原因。已有句柄的操作失败时，传入该句柄查询。独立解析和地址转换函数应直接检查返回值。

```c
RAWSOCK_AUTO_CLOSE rawsock_t* s = rawsock_open(&cfg);
if (!s) {
    rawsock_err_t err = rawsock_last_err(NULL);
    int sys_errno = rawsock_last_errno(NULL);
    printf("错误: %s (errno=%d)\n", rawsock_strerror(err), sys_errno);
}
```

## 主要数据结构

Linux 下默认 IPv4 配置（`hdr_incl = true`、`protocol = 0`）会选择 `IPPROTO_RAW`，不能用于接收所有协议。接收时请指定协议。

`rawsock_set_timeout()` 的接收和发送参数分别生效，单位为毫秒。正值设置超时，`0` 取消超时，负值保留原设置。**从旧版本升级时**，如果原来传 `0` 是为了跳过某一项，请改传 `-1`。

函数先设置接收超时，再设置发送超时。若后者失败，已生效的接收设置会保留。

### 配置
```c
typedef struct {
    int af;              /* AF_INET / AF_INET6 */
    int protocol;        /* IPPROTO_TCP / UDP / ICMP / 0 */
    int rcv_timeout_ms;
    int snd_timeout_ms;
    bool hdr_incl;       /* IPv4 用户态构造 IP 头 */
    bool broadcast;
} rawsock_cfg_t;
```

### 解析后的数据包信息（`rawsock_pkt_t`）
```c
typedef struct {
    uint64_t timestamp_us;
    size_t   pkt_len;
    char     src_ip[46];
    char     dst_ip[46];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  ip_ver;       /* 4 or 6 */
    uint8_t  protocol;
    uint8_t  l4_parsed;    /* 1 if TCP/UDP/ICMP parsed OK */
    union {
        rawsock_tcp_t  tcp;
        rawsock_udp_t  udp;
        rawsock_icmp_t icmp;
    } l4;
} rawsock_pkt_t;
```

## C++ 封装

提供 header-only 的 C++ 封装 `rawsock.hpp`，支持 RAII 和异常：

```cpp
#define RAWSOCK_IMPLEMENTATION
#include "rawsock.hpp"
#include <iostream>

int main() {
    try {
        rawsock::socket sock = rawsock::socket::open_ip4(IPPROTO_ICMP);
        uint8_t buf[1024];
        ssize_t n = sock.recv(buf, sizeof(buf));
        std::cout << "收到 " << n << " 字节\n";
    } catch (const rawsock::error& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
}
```

编译 C++ 示例：
```bash
# C++ 示例直接定义 RAWSOCK_IMPLEMENTATION 即可
g++ -std=c++11 -o myprogram myprogram.cpp
```

## 示例程序

| 示例 | 说明 | 用法 |
|------|------|------|
| `simple_send.cpp` | 基础发送 | `sudo ./simple_send [udp\|icmp]` |
| `simple_capture.cpp` | 基础抓包 | `sudo ./simple_capture [proto] [iface]` |
| `arp_scan.cpp` | ARP 扫描器 | `sudo ./arp_scan 192.168.1.0/24` |
| `ping_sweep.cpp` | ICMP 探测 | `sudo ./ping_sweep 192.168.1.0/24` |
| `arp_monitor.cpp` | ARP 欺骗检测 | `sudo ./arp_monitor [iface]` |
| `packet_logger.cpp` | 旧版记录示例，依赖默认协议，Linux 下无法接收所有协议 | 仅供阅读 |

> **Linux 限制**：`capture` 和 `simple_capture` 中的 `all` 选项不能实现全协议接收。以下是指定协议和回环接口的示例：
> ```bash
> sudo ./simple_capture udp lo   # Linux
> sudo ./simple_capture udp lo0  # macOS
> ```

编译所有示例：
```bash
g++ -std=c++11 -o examples/arp_scan      examples/arp_scan.cpp
g++ -std=c++11 -o examples/ping_sweep   examples/ping_sweep.cpp
g++ -std=c++11 -o examples/arp_monitor  examples/arp_monitor.cpp
g++ -std=c++11 -o examples/packet_logger examples/packet_logger.cpp
g++ -std=c++11 -o examples/simple_capture examples/simple_capture.cpp
g++ -std=c++11 -o examples/simple_send   examples/simple_send.cpp
```

## 编译测试

```bash
# 离线单元测试，无需 root 或外部网络
cc -std=c11 -Wall -Wextra -o tests/offline_unit_test tests/offline_unit_test.c
./tests/offline_unit_test
c++ -std=c++11 -Wall -Wextra -o tests/offline_cpp_test tests/offline_cpp_test.cpp
./tests/offline_cpp_test

# C send/recv 测试（需要 root）
sudo ./tests/send_recv_test

# 运行抓包示例
sudo ./examples/capture tcp
```

## 注意事项

1. **权限**：raw socket 需要 root 或 `CAP_NET_RAW` capability
2. **单实现规则**：每个程序只在一个 C 或 C++ 源文件中定义 `RAWSOCK_IMPLEMENTATION`，且应在首次包含库头文件之前定义
3. **缓冲区**：建议使用 `RAWSOCK_MAX_PACKET` (65535) 字节的缓冲区
4. **平台**：主要支持 Linux；macOS 部分功能受限（如 `SO_BINDTODEVICE` 不可用）

## 许可证

[MIT License](LICENSE)，全文见仓库根目录的 `LICENSE` 文件。
