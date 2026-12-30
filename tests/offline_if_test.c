#include <assert.h>
#include "../rawsock_if.h"

int main(void)
{
#if defined(__APPLE__)
    const char *loopback = "lo0";
#else
    const char *loopback = "lo";
#endif
    rawsock_if_info_t info = {0};
    assert(rawsock_if_query(NULL, &info) == -1 && errno == EINVAL);
    assert(rawsock_if_query("", &info) == -1 && errno == EINVAL);
    assert(rawsock_if_query(loopback, NULL) == -1 && errno == EINVAL);
    assert(rawsock_if_query("this-device-name-is-too-long", &info) == -1);
    assert(errno == ENAMETOOLONG);
    assert(rawsock_if_query(loopback, &info) == 0);
    assert(info.index == if_nametoindex(loopback) && info.index != 0);
    assert(info.mtu > 0);
    assert(info.up == 0 || info.up == 1);
    assert(info.running == 0 || info.running == 1);
    unsigned index = info.index;
    assert(rawsock_if_query("no/such/dev", &info) == -1);
    assert(info.index == index);
    return 0;
}
