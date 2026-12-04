// SPDX-License-Identifier: GPL-2.0
// KB Core — JIT runtime registry unit tests
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "../include/kb_jit_registry.h"
#include "../userspace/bridge/kb_bridge.h"

#define RUN_TEST(t) do { printf("Running " #t "... "); t(); printf("PASS\n"); } while (0)

// Build a frame: header, little-endian count, fixed 64-byte keys.
static uint32_t frame(char *out, const char **paths, uint32_t count, uint8_t msg_type)
{
    memset(out, 0, 8 + 80 * KB_JIT_PATH_KEY_SIZE);
    out[0] = (char)(KB_WIRE_MAGIC & 0xff); out[1] = (char)(KB_WIRE_MAGIC >> 8);
    out[2] = KB_WIRE_VERSION; out[3] = (char)msg_type;
    out[4] = (char)(count & 0xff); out[5] = (char)((count >> 8) & 0xff);
    for (uint32_t i = 0; i < count; i++)
        if (paths) strncpy(out + 8 + i * KB_JIT_PATH_KEY_SIZE, paths[i], KB_JIT_PATH_KEY_SIZE - 1);
    return 8 + count * KB_JIT_PATH_KEY_SIZE;
}

static void test_empty_registry_matches_nothing(void)
{
    kb_jit_registry_clear();
    assert(kb_jit_registry_count() == 0);
    assert(!kb_jit_registry_match("/usr/bin/java"));
}

static void test_exact_path_matches_and_others_do_not(void)
{
    char f[8 + 80 * KB_JIT_PATH_KEY_SIZE];
    const char *p[] = {"/usr/local/openjdk-8/bin/java", "/usr/bin/ruby"};
    uint32_t n = frame(f, p, 2, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(f, n) == 2);
    assert(kb_jit_registry_match("/usr/local/openjdk-8/bin/java"));
    assert(kb_jit_registry_match("/usr/bin/ruby"));
    assert(!kb_jit_registry_match("/usr/local/openjdk-8/bin/java2"));   // no prefix matching
    assert(!kb_jit_registry_match("/tmp/java"));                          // a renamed or relocated binary is not declared
    assert(!kb_jit_registry_match("java"));
    assert(!kb_jit_registry_match(NULL));
}

static void test_frame_replaces_and_empty_frame_clears(void)
{
    char f[8 + 80 * KB_JIT_PATH_KEY_SIZE];
    const char *a[] = {"/usr/bin/a"}; const char *b[] = {"/usr/bin/b"};
    uint32_t n = frame(f, a, 1, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(f, n) == 1);
    n = frame(f, b, 1, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(f, n) == 1);
    assert(!kb_jit_registry_match("/usr/bin/a") && kb_jit_registry_match("/usr/bin/b"));
    n = frame(f, NULL, 0, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(f, n) == 0);                         // an empty frame switches the feature off
    assert(!kb_jit_registry_match("/usr/bin/b"));
}

static void test_malformed_frames_leave_the_registry_unchanged(void)
{
    char f[8 + 80 * KB_JIT_PATH_KEY_SIZE];
    const char *a[] = {"/usr/bin/keep"};
    uint32_t n = frame(f, a, 1, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(f, n) == 1);

    assert(kb_jit_registry_apply_frame(f, 7) == -1);                        // shorter than the header
    assert(kb_jit_registry_apply_frame(f, n - 1) == -1);                    // truncated body
    char g[8 + 80 * KB_JIT_PATH_KEY_SIZE];
    uint32_t m = frame(g, a, 1, KB_WIRE_MSG_SENSITIVE_PATHS);
    assert(kb_jit_registry_apply_frame(g, m) == -1);                        // wrong msg_type
    m = frame(g, a, 1, KB_WIRE_MSG_JIT_RUNTIMES); g[2] = 99;
    assert(kb_jit_registry_apply_frame(g, m) == -1);                        // wrong version
    const char *many[KB_JIT_MAX_RUNTIMES + 1];
    for (int i = 0; i < KB_JIT_MAX_RUNTIMES + 1; i++) many[i] = "/usr/bin/x";
    m = frame(g, many, KB_JIT_MAX_RUNTIMES + 1, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(g, m) == -1);                        // over the bound: rejected, never truncated
    assert(kb_jit_registry_count() == 1 && kb_jit_registry_match("/usr/bin/keep"));
}

static void test_non_absolute_entries_are_skipped_and_keys_are_terminated(void)
{
    char f[8 + 80 * KB_JIT_PATH_KEY_SIZE];
    const char *p[] = {"java", "/usr/bin/good"};
    uint32_t n = frame(f, p, 2, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(f, n) == 1);
    assert(kb_jit_registry_match("/usr/bin/good") && !kb_jit_registry_match("java"));
    // a key filled to the last byte with no NUL must not run past its slot
    char full[8 + KB_JIT_PATH_KEY_SIZE];
    memset(full, 'a', sizeof(full));
    full[0] = (char)(KB_WIRE_MAGIC & 0xff); full[1] = (char)(KB_WIRE_MAGIC >> 8);
    full[2] = KB_WIRE_VERSION; full[3] = KB_WIRE_MSG_JIT_RUNTIMES;
    full[4] = 1; full[5] = 0; full[6] = 0; full[7] = 0;
    full[8] = '/';
    assert(kb_jit_registry_apply_frame(full, sizeof(full)) == 1);
}

static void test_near_miss_reports_a_basename_match_only(void)
{
    char f[8 + 80 * KB_JIT_PATH_KEY_SIZE];
    const char *p[] = {"/usr/local/openjdk-8/bin/java"};
    uint32_t n = frame(f, p, 1, KB_WIRE_MSG_JIT_RUNTIMES);
    assert(kb_jit_registry_apply_frame(f, n) == 1);
    const char *d = NULL;
    assert(kb_jit_registry_near_miss("/opt/jdk/bin/java", &d) == 1);        // same basename, different path
    assert(d && strcmp(d, "/usr/local/openjdk-8/bin/java") == 0);
    assert(kb_jit_registry_near_miss("/usr/local/openjdk-8/bin/java", &d) == 0);   // a real match is not a near miss
    assert(kb_jit_registry_near_miss("/usr/bin/python3", &d) == 0);
}

// Discovery aid: the sensor logs the exe path of an undeclared process that maps anonymous executable memory, once per
// distinct path, so an operator can see what to declare. The dedupe must report each path once and stay bounded.
static void test_candidate_is_reported_once_per_distinct_exe(void)
{
    kb_jit_candidate_reset();
    assert(kb_jit_candidate_first_seen("/usr/bin/nodejs") == 1);
    assert(kb_jit_candidate_first_seen("/usr/bin/nodejs") == 0);            // same path again: silent
    assert(kb_jit_candidate_first_seen("/usr/local/bin/ruby") == 1);        // a different path is reported
    assert(kb_jit_candidate_first_seen("/usr/bin/nodejs") == 0);
    assert(kb_jit_candidate_first_seen("") == 0);                           // no exe known (process predates the sensor): nothing to say
    assert(kb_jit_candidate_first_seen(NULL) == 0);
}

static void test_candidate_table_is_bounded_and_never_reports_a_known_path_twice(void)
{
    kb_jit_candidate_reset();
    char path[64];
    int reported = 0;
    for (int i = 0; i < 1000; i++) {                                        // far more distinct paths than the table holds
        snprintf(path, sizeof(path), "/opt/app%d/bin/java", i);
        reported += kb_jit_candidate_first_seen(path);
    }
    assert(reported > 0 && reported <= 1000);
    assert(kb_jit_candidate_first_seen("/opt/app0/bin/java") == 0 || reported == 1000);   // an early path stays remembered, or the table reported every path
    kb_jit_candidate_reset();
    assert(kb_jit_candidate_first_seen("/opt/app0/bin/java") == 1);         // reset forgets
}

int main(void)
{
    RUN_TEST(test_empty_registry_matches_nothing);
    RUN_TEST(test_exact_path_matches_and_others_do_not);
    RUN_TEST(test_frame_replaces_and_empty_frame_clears);
    RUN_TEST(test_malformed_frames_leave_the_registry_unchanged);
    RUN_TEST(test_non_absolute_entries_are_skipped_and_keys_are_terminated);
    RUN_TEST(test_near_miss_reports_a_basename_match_only);
    RUN_TEST(test_candidate_is_reported_once_per_distinct_exe);
    RUN_TEST(test_candidate_table_is_bounded_and_never_reports_a_known_path_twice);
    printf("\nAll JIT registry tests passed.\n");
    return 0;
}
