// SPDX-License-Identifier: GPL-2.0
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include "kb_frame_drain.h"

int kb_frame_discard_head(int fd, uint32_t max_len)
{
    unsigned char hdr[4];
    ssize_t n = recv(fd, hdr, sizeof(hdr), MSG_PEEK | MSG_DONTWAIT);
    if (n < (ssize_t)sizeof(hdr))
        return 0;                                    // no complete length prefix yet

    uint32_t len = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) | ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    if (len > max_len)
        return -1;                                   // not a frame boundary any more: the caller must reconnect

    int avail = 0;
    if (ioctl(fd, FIONREAD, &avail) != 0 || avail < 0)
        return 0;
    size_t total = sizeof(hdr) + (size_t)len;
    if ((size_t)avail < total)
        return 0;                                    // wait for the rest; consuming a partial frame would desync

    char chunk[4096];
    size_t left = total;
    while (left > 0) {
        size_t want = left < sizeof(chunk) ? left : sizeof(chunk);
        ssize_t r = recv(fd, chunk, want, MSG_DONTWAIT);
        if (r <= 0)
            return left == total ? 0 : -1;           // failed mid-frame after it was confirmed present: stream is unusable
        left -= (size_t)r;
    }
    return 1;
}
