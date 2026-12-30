#include <cassert>
#include <cerrno>
#include <type_traits>
#include <utility>

#define RAWSOCK_IMPLEMENTATION
#include "../rawsock.h"
#include "../rawsock.hpp"

int main() {
    static_assert(!std::is_copy_constructible<rawsock::socket>::value, "unique owner");
    static_assert(std::is_nothrow_move_constructible<rawsock::socket>::value, "movable");
    rawsock::socket empty;
    assert(std::string(rawsock::version()) == RAWSOCK_VERSION_STRING);
    empty.reset_stats();
    assert(empty.stats().recv_ok == 0 && empty.stats().send_ok == 0);
    rawsock::socket moved(std::move(empty));
    assert(!empty && !moved);
    moved.close();

    rawsock_cfg_t invalid = RAWSOCK_CFG_DEFAULT;
    invalid.af = -1;
    try {
        rawsock::socket rejected(invalid);
        assert(false && "invalid family should throw");
    } catch (const rawsock::error& e) {
        assert(e.code() == RSE_INVAL && e.sys_errno() == EINVAL);
    }

    uint8_t address[16];
    rawsock::pton("2001:db8::1", AF_INET6, address, sizeof(address));
    assert(rawsock::ntop(address, AF_INET6) == "2001:db8::1");
    const uint8_t header[20] = {0x45, 0, 0, 20};
    rawsock_ip4_t ip;
    const void* payload = nullptr;
    rawsock::parse_ip4(header, sizeof(header), ip, &payload);
    assert(payload == header + sizeof(header));
}
