#ifndef RAWSOCK_IF_H
#define RAWSOCK_IF_H

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#if defined(__linux__) && !defined(IFF_UP)
/* Strict glibc modes hide struct ifreq in net/if.h. */
#include <linux/if.h>
#endif

typedef struct {
    unsigned index;
    int mtu;
    int up;
    int running;
} rawsock_if_info_t;

/* Read a named local interface. Returns -1 with errno, leaving out unchanged.
 * Flags describe the OS interface state, not Internet reachability. */
static inline int rawsock_if_query(const char *name, rawsock_if_info_t *out)
{
    struct ifreq request;
    rawsock_if_info_t result;
    if (!name || !*name || !out) {
        errno = EINVAL;
        return -1;
    }
    size_t length = strlen(name);
    if (length >= sizeof request.ifr_name) {
        errno = ENAMETOOLONG;
        return -1;
    }
    result.index = if_nametoindex(name);
    if (!result.index) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&request, 0, sizeof request);
    memcpy(request.ifr_name, name, length + 1);
    if (ioctl(fd, SIOCGIFFLAGS, &request) < 0) goto fail;
    result.up = !!(request.ifr_flags & IFF_UP);
    result.running = !!(request.ifr_flags & IFF_RUNNING);
    if (ioctl(fd, SIOCGIFMTU, &request) < 0) goto fail;
    result.mtu = request.ifr_mtu;
    close(fd);
    *out = result;
    return 0;

fail: {
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}
}
#endif
