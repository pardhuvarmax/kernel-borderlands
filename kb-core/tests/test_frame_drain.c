// SPDX-License-Identifier: GPL-2.0
// KB Core — unknown-frame discard unit tests (socketpair, no BPF)
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <sys/socket.h>
#include "../userspace/bridge/kb_frame_drain.h"

#define RUN_TEST(t) do { printf("Running " #t "... "); t(); printf("PASS\n"); } while (0)

static void pair(int sv[2])
{
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
}

// Send [len LE][len bytes filled with fill].
static void send_frame(int fd, uint32_t len, char fill)
{
    unsigned char hdr[4] = { (unsigned char)(len), (unsigned char)(len >> 8), (unsigned char)(len >> 16), (unsigned char)(len >> 24) };
    char body[70000];
    assert(len <= sizeof(body));
    memset(body, fill, len);
    assert(write(fd, hdr, 4) == 4);
    assert(len == 0 || write(fd, body, len) == (ssize_t)len);
}

// The next frame on fd must be exactly [len][len bytes of fill], and nothing else may remain.
static void expect_frame(int fd, uint32_t len, char fill)
{
    unsigned char hdr[4];
    assert(read(fd, hdr, 4) == 4);
    uint32_t got = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    assert(got == len);
    char body[512];
    assert(len <= sizeof(body) && read(fd, body, len) == (ssize_t)len);
    for (uint32_t i = 0; i < len; i++) assert(body[i] == fill);
}

static void test_short_unknown_frame_does_not_swallow_the_next_frame(void)
{
    int sv[2]; pair(sv);
    send_frame(sv[1], 20, 'u');      // unknown, far below the old 256-byte read
    send_frame(sv[1], 72, 'c');      // a real containment command right behind it
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 1);
    expect_frame(sv[0], 72, 'c');    // the old code consumed this one too
    close(sv[0]); close(sv[1]);
}

static void test_long_unknown_frame_leaves_no_tail(void)
{
    int sv[2]; pair(sv);
    send_frame(sv[1], 4168, 'j');    // a full 65-entry registry frame, far above the old 256-byte read
    send_frame(sv[1], 72, 'c');
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 1);
    expect_frame(sv[0], 72, 'c');    // the old code left 3900 bytes that were then misread as length prefixes
    close(sv[0]); close(sv[1]);
}

static void test_back_to_back_unknown_frames_are_discarded_one_per_call(void)
{
    int sv[2]; pair(sv);
    send_frame(sv[1], 10, 'a'); send_frame(sv[1], 300, 'b'); send_frame(sv[1], 72, 'c');
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 1);
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 1);
    expect_frame(sv[0], 72, 'c');
    close(sv[0]); close(sv[1]);
}

static void test_partial_frame_consumes_nothing_until_it_is_complete(void)
{
    int sv[2]; pair(sv);
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 0);          // empty socket (non-blocking)
    unsigned char hdr[4] = { 100, 0, 0, 0 };
    assert(write(sv[1], hdr, 2) == 2);                                          // half a header
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 0);
    assert(write(sv[1], hdr + 2, 2) == 2);                                      // header complete, body missing
    char half[50]; memset(half, 'p', sizeof(half));
    assert(write(sv[1], half, 50) == 50);                                       // half the body
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 0);
    assert(write(sv[1], half, 50) == 50);                                       // the rest
    send_frame(sv[1], 72, 'c');
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 1);
    expect_frame(sv[0], 72, 'c');                                               // nothing was eaten while waiting
    close(sv[0]); close(sv[1]);
}

static void test_absurd_length_reports_a_corrupt_stream_and_consumes_nothing(void)
{
    int sv[2]; pair(sv);
    send_frame(sv[1], 0, 0);                                                    // zero-length frame is legal and discarded
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == 1);
    unsigned char hdr[4] = { 0xff, 0xff, 0xff, 0x7f };                          // 2 GiB: desynchronised
    assert(write(sv[1], hdr, 4) == 4);
    assert(kb_frame_discard_head(sv[0], KB_FRAME_DRAIN_MAX_LEN) == -1);
    unsigned char again[4];
    assert(read(sv[0], again, 4) == 4 && memcmp(again, hdr, 4) == 0);           // still there for the caller to close on
    close(sv[0]); close(sv[1]);
}

int main(void)
{
    RUN_TEST(test_short_unknown_frame_does_not_swallow_the_next_frame);
    RUN_TEST(test_long_unknown_frame_leaves_no_tail);
    RUN_TEST(test_back_to_back_unknown_frames_are_discarded_one_per_call);
    RUN_TEST(test_partial_frame_consumes_nothing_until_it_is_complete);
    RUN_TEST(test_absurd_length_reports_a_corrupt_stream_and_consumes_nothing);
    printf("\nAll frame-discard tests passed.\n");
    return 0;
}
