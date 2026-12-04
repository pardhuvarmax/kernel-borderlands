// SPDX-License-Identifier: GPL-2.0
// KB Core — discard exactly one unrecognised length-prefixed frame from a stream socket.
//
// handle_incoming_containment_cmd() used to drop an unrecognised frame with recv(fd, buf, 256, MSG_DONTWAIT): up to
// 256 bytes whatever the frame's own length prefix said. A frame longer than 256 bytes left a tail that was then read as
// the next length prefix (stream desync); a shorter one also swallowed whatever followed it, possibly a real containment
// command. This consumes exactly 4 + length bytes.
#ifndef KB_FRAME_DRAIN_H
#define KB_FRAME_DRAIN_H

#include <stdint.h>

// Largest frame the control socket is ever expected to carry (the biggest registry push is 8 + 64 * 64 bytes).
#define KB_FRAME_DRAIN_MAX_LEN 65536

// Frame = [4-byte LE length][length bytes]. Returns:
//    1  one whole frame was consumed;
//    0  nothing consumed (fewer than 4 header bytes, or the frame has not fully arrived yet: call again later);
//   -1  the length prefix is above max_len, so the stream is corrupt: consume nothing and let the caller close it.
int kb_frame_discard_head(int fd, uint32_t max_len);

#endif
