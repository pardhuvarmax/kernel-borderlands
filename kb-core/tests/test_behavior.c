// SPDX-License-Identifier: GPL-2.0
// KB Core — Behavior Engine Unit Tests

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include "../include/kb_scoring.h"
#include "../include/kb_evidence.h"
#include "../include/kb_behavior.h"
#include "../include/kb_rules.h"
#include "../include/kb_memclass.h"

// Define a test runner macro
#define RUN_TEST(test) \
    do { \
        printf("Running " #test "... "); \
        test(); \
        printf("PASS\n"); \
    } while (0)

// Helper to simulate a simple unified event
static struct kb_unified_event make_event(uint32_t pid, uint8_t event_type, uint64_t ts_ns)
{
    struct kb_unified_event e;
    memset(&e, 0, sizeof(e));
    e.pid = pid;
    e.ppid = 1;
    e.uid = 1000;
    strcpy((char *)e.comm, "test_proc");
    e.event_type = event_type;
    e.ts_ns = ts_ns;
    return e;
}

// Test 1: Verify initialization and simple SAFE state
static void test_initialization(void)
{
    kb_evidence_init();
    kb_behavior_init();

    kb_evidence_t *ev = kb_evidence_get(1234);
    assert(ev == NULL);

    kb_behavior_record_t *rec = kb_behavior_get(1234);
    assert(rec == NULL);
}

// Test 2: Verify sequential transition SAFE -> OBSERVED -> SUSPICIOUS -> BORDERLANDS -> COMPROMISED
static void test_sequential_transitions(void)
{
    kb_evidence_init();
    kb_behavior_init();
    kb_scoring_init();

    uint32_t pid = 2222;
    uint64_t ts = 1000000000ULL; // 1s

    // Fetch process state records
    kb_evidence_t *ev = kb_evidence_get_or_create(pid, 1, 1000, "test_proc", ts);
    assert(ev != NULL);

    // Initial state check
    kb_behavior_result_t r = kb_behavior_evaluate(ev);
    assert(r.record->state == KB_STATE_SAFE);
    assert(r.state_changed == 0);

    // 1. Trigger SAFE -> OBSERVED via privilege change
    kb_evidence_set_flag(ev, KB_EV_PRIVILEGE_GAINED, ts);
    r = kb_behavior_evaluate(ev);
    assert(r.state_changed == 1);
    assert(r.prev_state == KB_STATE_SAFE);
    assert(r.new_state == KB_STATE_OBSERVED);
    assert(r.reason == KB_REASON_PRIVILEGE_CHANGE);

    // 2. Trigger OBSERVED -> SUSPICIOUS via credential file access
    ts += 1000000000ULL; // +1s
    kb_evidence_set_flag(ev, KB_EV_SHADOW_ACCESS, ts);
    kb_evidence_push_seq(ev, KB_SEQ_CRED_FILE);
    r = kb_behavior_evaluate(ev);
    assert(r.state_changed == 1);
    assert(r.prev_state == KB_STATE_OBSERVED);
    assert(r.new_state == KB_STATE_SUSPICIOUS);
    assert(r.reason == KB_REASON_CRED_FILE_ACCESS);

    // 3. Trigger SUSPICIOUS -> BORDERLANDS via RWX memory mapping
    ts += 1000000000ULL; // +1s
    kb_evidence_set_flag(ev, KB_EV_RWX_MAPPING, ts);
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);
    r = kb_behavior_evaluate(ev);
    assert(r.state_changed == 1);
    assert(r.prev_state == KB_STATE_SUSPICIOUS);
    assert(r.new_state == KB_STATE_BORDERLANDS);
    assert(r.reason == KB_REASON_RWX_MEMORY);

    // 4. Trigger BORDERLANDS -> COMPROMISED via reverse shell (outbound + shell spawned sequence)
    ts += 1000000000ULL; // +1s
    kb_evidence_set_flag(ev, KB_EV_OUTBOUND_CONNECT, ts);
    kb_evidence_push_seq(ev, KB_SEQ_OUTBOUND_CONNECT);
    kb_evidence_set_flag(ev, KB_EV_SPAWNED_SHELL, ts + 10000000ULL);
    kb_evidence_push_seq(ev, KB_SEQ_EXEC_SHELL);
    
    r = kb_behavior_evaluate(ev);
    assert(r.state_changed == 1);
    assert(r.prev_state == KB_STATE_BORDERLANDS);
    assert(r.new_state == KB_STATE_COMPROMISED);
    assert(r.reason == KB_REASON_REVERSE_SHELL_CHAIN);
}

// Test 3: Verify high-confidence direct transition SAFE -> COMPROMISED via IOC sequence
static void test_direct_ioc_compromised(void)
{
    kb_evidence_init();
    kb_behavior_init();
    kb_scoring_init();

    uint32_t pid = 3333;
    uint64_t ts = 1000000000ULL;

    kb_evidence_t *ev = kb_evidence_get_or_create(pid, 1, 1000, "test_proc", ts);
    
    // Simulate exact IOC sequence: exec -> outbound -> RWX mapping within 30 seconds
    kb_evidence_push_seq(ev, KB_SEQ_EXEC);
    ev->first_exec_ns = ts;

    ts += 5000000000ULL; // +5s
    kb_evidence_set_flag(ev, KB_EV_EXEC_FROM_TMP, ts); // sets optional flag

    ts += 5000000000ULL; // +5s
    kb_evidence_set_flag(ev, KB_EV_OUTBOUND_CONNECT, ts);
    kb_evidence_push_seq(ev, KB_SEQ_OUTBOUND_CONNECT);

    ts += 5000000000ULL; // +5s
    kb_evidence_set_flag(ev, KB_EV_RWX_MAPPING, ts);
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);

    // Evaluate
    kb_behavior_result_t r = kb_behavior_evaluate(ev);
    assert(r.state_changed == 1);
    assert(r.prev_state == KB_STATE_SAFE);
    assert(r.new_state == KB_STATE_COMPROMISED);
    assert(r.reason == KB_REASON_KNOWN_IOC_SEQUENCE);
}

// Test 4: Verify time window checks (if events are too far apart, the rule should not trigger)
static void test_time_window_validation(void)
{
    kb_evidence_init();
    kb_behavior_init();
    kb_scoring_init();

    uint32_t pid = 4444;
    uint64_t ts = 1000000000ULL;

    kb_evidence_t *ev = kb_evidence_get_or_create(pid, 1, 1000, "test_proc", ts);

    // Sequence matches, but time window exceeded:
    // First event (exec)
    kb_evidence_push_seq(ev, KB_SEQ_EXEC);
    ev->first_exec_ns = ts;

    ts += 5000000000ULL; // +5s
    kb_evidence_set_flag(ev, KB_EV_EXEC_FROM_TMP, ts);

    ts += 5000000000ULL; // +5s
    kb_evidence_set_flag(ev, KB_EV_OUTBOUND_CONNECT, ts);
    kb_evidence_push_seq(ev, KB_SEQ_OUTBOUND_CONNECT);

    // Gap is 40 seconds (greater than 30s rule limit)
    ts += 40000000000ULL; // +40s
    kb_evidence_set_flag(ev, KB_EV_RWX_MAPPING, ts);
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);

    // Evaluate: rule "known_ioc_sequence" should NOT trigger because of time window constraint
    kb_behavior_result_t r = kb_behavior_evaluate(ev);
    assert(r.new_state != KB_STATE_COMPROMISED);
}

// Test 5: spec state diagram, "OBSERVED --> BORDERLANDS : Memory Injection (process_vm_writev)"
// and the shellcode_injection sample rule (min_source_state SAFE): a cross-process
// memory write promotes straight to BORDERLANDS from a CLEAN process. It used to
// need SUSPICIOUS first, so a clean process could inject without any zone change.
static void test_cross_process_write_from_clean_process_is_borderlands(void)
{
    kb_evidence_init();
    kb_behavior_init();
    kb_scoring_init();

    uint64_t ts = 1000000000ULL;
    kb_evidence_t *ev = kb_evidence_get_or_create(5001, 1, 1000, "injector", ts);
    kb_evidence_set_flag(ev, KB_EV_PROC_MEM_WRITE, ts);        // what the sensor sets for process_vm_writev
    kb_evidence_push_seq(ev, KB_SEQ_PROC_MEM_WRITE);

    kb_behavior_result_t r = kb_behavior_evaluate(ev);
    assert(r.state_changed == 1);
    assert(r.prev_state == KB_STATE_SAFE);
    assert(r.new_state == KB_STATE_BORDERLANDS);
    assert(r.reason == KB_REASON_PROC_MEM_WRITE);
}

// Test 6: a plain RWX mapping (JITs, browsers) must NOT jump straight to BORDERLANDS
// from a clean process; it still needs SUSPICIOUS first.
static void test_rwx_mapping_alone_from_clean_process_is_not_borderlands(void)
{
    kb_evidence_init();
    kb_behavior_init();
    kb_scoring_init();

    uint64_t ts = 1000000000ULL;
    kb_evidence_t *ev = kb_evidence_get_or_create(5002, 1, 1000, "jit", ts);
    kb_evidence_set_flag(ev, KB_EV_RWX_MAPPING, ts);
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);

    kb_behavior_result_t r = kb_behavior_evaluate(ev);
    kb_behavior_record_t *rec = kb_behavior_get(5002);
    assert(rec != NULL);
    assert(rec->state != KB_STATE_BORDERLANDS && rec->state != KB_STATE_COMPROMISED);
    (void)r;
}

// Test 7: ...but RWX from an already-SUSPICIOUS process still escalates (rwx_memory_abuse).
static void test_rwx_mapping_from_suspicious_process_is_borderlands(void)
{
    kb_evidence_init();
    kb_behavior_init();
    kb_scoring_init();

    uint64_t ts = 1000000000ULL;
    kb_evidence_t *ev = kb_evidence_get_or_create(5003, 1, 1000, "p", ts);
    kb_evidence_set_flag(ev, KB_EV_SHADOW_ACCESS, ts);          // -> SUSPICIOUS (credential file access)
    kb_evidence_push_seq(ev, KB_SEQ_SHADOW_ACCESS);
    kb_behavior_evaluate(ev);
    kb_behavior_record_t *rec = kb_behavior_get(5003);
    assert(rec != NULL && rec->state >= KB_STATE_OBSERVED);

    ts += 1000000000ULL;
    kb_evidence_set_flag(ev, KB_EV_RWX_MAPPING, ts);
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);
    for (int i = 0; i < 4; i++)                                  // let the staged machine step up
        kb_behavior_evaluate(ev);
    rec = kb_behavior_get(5003);
    assert(rec->state >= KB_STATE_BORDERLANDS);
}

// Test 8: the sensor must tell an ordinary RWX mapping from a cross-process write.
// An anonymous mmap has addr == 0 (the hint) as well; only the process_vm_writev
// marker has prot == 0.
static void test_memory_event_classification(void)
{
    assert(kb_classify_memory_event(0, 7, 1) == KB_MEM_RWX_MAPPING);             // anonymous RWX mmap (addr hint 0)
    assert(kb_classify_memory_event(0x7f0000000000ULL, 7, 1) == KB_MEM_RWX_MAPPING);
    assert(kb_classify_memory_event(0, 0, 1) == KB_MEM_CROSS_PROCESS_WRITE);     // process_vm_writev marker
    assert(kb_classify_memory_event(0, 7, 0) == KB_MEM_NONE);                    // not rwx
    assert(kb_classify_memory_event(0, 0, 0) == KB_MEM_NONE);
}


// ── B1: exec-path classification and connect-burst evidence ────────────────
static void test_classify_exec_path(void)
{
    assert(kb_evidence_classify_exec_path(NULL) == 0);
    assert(kb_evidence_classify_exec_path("") == 0);
    assert(kb_evidence_classify_exec_path("/usr/bin/ls") == 0);
    assert(kb_evidence_classify_exec_path("/tmp/payload") == KB_EV_EXEC_FROM_TMP);
    assert(kb_evidence_classify_exec_path("/dev/shm/x") == KB_EV_EXEC_FROM_TMP);
    assert(kb_evidence_classify_exec_path("/var/tmp/x") == KB_EV_EXEC_FROM_TMP);
    assert(kb_evidence_classify_exec_path("/tmpfoo/x") == 0);          // prefix must end at '/'
    assert(kb_evidence_classify_exec_path("/proc/self/fd/3") == KB_EV_EXEC_FROM_PROC);
    assert(kb_evidence_classify_exec_path("/proc/1234/fd/7") == KB_EV_EXEC_FROM_PROC);
    assert(kb_evidence_classify_exec_path("/proc/cpuinfo") == 0);
    assert(kb_evidence_classify_exec_path("/bin/bash") == KB_EV_SPAWNED_SHELL);
    assert(kb_evidence_classify_exec_path("/usr/bin/zsh") == KB_EV_SPAWNED_SHELL);
    assert(kb_evidence_classify_exec_path("sh") == KB_EV_SPAWNED_SHELL);
    assert(kb_evidence_classify_exec_path("/usr/bin/bashful") == 0);   // exact basename only
    assert(kb_evidence_classify_exec_path("/tmp/sh") ==
           (KB_EV_EXEC_FROM_TMP | KB_EV_SPAWNED_SHELL));
}

static void test_exec_flag_has_tty_bit(void)
{
    // The sensor clears SPAWNED_SHELL when the exec event carries the tty bit;
    // the gate is a plain mask, so pin the constant and the interaction.
    assert(KB_EXEC_FLAG_HAS_TTY == 0x1u);
    uint64_t m = kb_evidence_classify_exec_path("/bin/bash");
    assert(m & KB_EV_SPAWNED_SHELL);
    uint32_t flags = KB_EXEC_FLAG_HAS_TTY;
    if (flags & KB_EXEC_FLAG_HAS_TTY) m &= ~KB_EV_SPAWNED_SHELL;
    assert(!(m & KB_EV_SPAWNED_SHELL));
}

static void test_rapid_connect_burst(void)
{
    kb_evidence_init();
    kb_evidence_t *ev = kb_evidence_get_or_create(900, 1, 1000, "scanner", 1);
    assert(ev);
    uint64_t t = 1000000000ULL;
    // 5 distinct IPs in 1s: not yet a burst (needs more than 5).
    for (uint32_t i = 1; i <= 5; i++)
        assert(!kb_evidence_note_connect(ev, 0x0a000000u + i, t + i * 100000000ULL));
    // Repeats to an already-seen IP do not count as new destinations.
    for (int i = 0; i < 20; i++)
        assert(!kb_evidence_note_connect(ev, 0x0a000001u, t + 600000000ULL + (uint64_t)i));
    // The 6th distinct IP inside the window trips it.
    assert(kb_evidence_note_connect(ev, 0x0a000006u, t + 700000000ULL));

    // Same IPs spread over minutes never burst.
    kb_evidence_t *slow = kb_evidence_get_or_create(901, 1, 1000, "slow", 1);
    for (uint32_t i = 1; i <= 12; i++)
        assert(!kb_evidence_note_connect(slow, 0x0b000000u + i, t + (uint64_t)i * 20000000000ULL));
}

static void test_b1_shell_connect_flag_combination(void)
{
    kb_evidence_init();
    kb_behavior_init();
    uint64_t ts = 5000000000ULL;
    // A shell that connects out carries both flags reverse_shell_compromised requires (flag combination only; rule evaluation is not exercised here).
    kb_evidence_t *ev = kb_evidence_get_or_create(902, 1, 1000, "bash", ts);
    kb_evidence_set_flag(ev, kb_evidence_classify_exec_path("/bin/bash"), ts);
    assert(ev->flags & KB_EV_SPAWNED_SHELL);
    kb_evidence_set_flag(ev, KB_EV_OUTBOUND_CONNECT, ts + 1000000ULL);
    assert((ev->flags & (KB_EV_SPAWNED_SHELL | KB_EV_OUTBOUND_CONNECT)) ==
           (KB_EV_SPAWNED_SHELL | KB_EV_OUTBOUND_CONNECT));
}

static void test_process_counters_and_latched_sequence_patterns(void)
{
    kb_evidence_init();
    kb_evidence_t *ev = kb_evidence_get_or_create(4242, 1, 0, "t", 7);
    assert(ev && !kb_evidence_counters_dirty(ev));

    // credential access then connect -> bit 0; shell then connect -> bit 1
    kb_evidence_push_seq(ev, KB_SEQ_SHADOW_ACCESS);
    assert(ev->seq_sig == 0);
    kb_evidence_push_seq(ev, KB_SEQ_EXEC_SHELL);
    kb_evidence_push_seq(ev, KB_SEQ_OUTBOUND_CONNECT);
    assert(ev->seq_sig == (KB_SEQSIG_CRED_THEN_CONNECT | KB_SEQSIG_SHELL_THEN_CONNECT));
    // connect then executable memory -> bit 2
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);
    assert(ev->seq_sig & KB_SEQSIG_CONNECT_THEN_MEMEXEC);

    // order matters: memory-exec BEFORE any connect sets nothing
    kb_evidence_t *ev2 = kb_evidence_get_or_create(4243, 1, 0, "t", 8);
    kb_evidence_push_seq(ev2, KB_SEQ_RWX_MAP);
    kb_evidence_push_seq(ev2, KB_SEQ_OUTBOUND_CONNECT);
    assert(ev2->seq_sig == 0);

    // latched: still set after the 32-entry ring has wrapped past the originals
    for (int i = 0; i < 3 * KB_EVIDENCE_SEQ_LEN; i++)
        kb_evidence_push_seq(ev, KB_SEQ_EXEC);
    assert(ev->seq_sig == (KB_SEQSIG_CRED_THEN_CONNECT | KB_SEQSIG_SHELL_THEN_CONNECT | KB_SEQSIG_CONNECT_THEN_MEMEXEC));

    // counters: saturating, dirty until sent
    assert(kb_evidence_counters_dirty(ev));            // seq_sig changed
    ev->sent_sig = ev->seq_sig;
    assert(!kb_evidence_counters_dirty(ev));
    kb_counter_inc(&ev->sensitive_file_count, 1);
    assert(kb_evidence_counters_dirty(ev));
    ev->sensitive_file_count = 0xFFFFFFFFu;
    kb_counter_inc(&ev->sensitive_file_count, 5);
    assert(ev->sensitive_file_count == 0xFFFFFFFFu);
}

static void test_bytes_sent_helper_is_monotone_saturating_and_dirties_counters(void)
{
    kb_evidence_init();
    kb_evidence_t *ev = kb_evidence_get_or_create(5150, 1, 0, "t", 9);
    assert(ev && !kb_evidence_counters_dirty(ev));
    kb_evidence_set_bytes_sent(ev, 5ULL * 1024 * 1024 + 100);       // 5 MiB and a bit
    assert(ev->bytes_sent_kib == 5 * 1024);
    assert(kb_evidence_counters_dirty(ev));
    ev->sent_bytes_kib = ev->bytes_sent_kib;
    assert(!kb_evidence_counters_dirty(ev));
    kb_evidence_set_bytes_sent(ev, 1024);                            // an evicted/re-created map entry must not lower it
    assert(ev->bytes_sent_kib == 5 * 1024);
    kb_evidence_set_bytes_sent(ev, 0xFFFFFFFFFFFFFFFFULL);           // saturates instead of wrapping
    assert(ev->bytes_sent_kib == 0xFFFFFFFFu);
}

// ── JIT scoping (docs/development/jit-scoping-design.md) ───────────────────
// A process the operator declared a JIT runtime (ev->jit_scoped) must not climb the state
// machine on anonymous-exec / RWX memory evidence alone, while every other signal, and every
// chain rule that corroborates a memory flag, behaves exactly as for any other process.

static kb_behavior_state_t jit_state_of(uint32_t pid)
{
    kb_behavior_record_t *rec = kb_behavior_get(pid);
    return rec ? rec->state : KB_STATE_SAFE;
}

static void jit_drive(kb_evidence_t *ev)
{
    for (int i = 0; i < 6; i++)          // the staged machine moves one level per evaluation
        kb_behavior_evaluate(ev);
}

static void jit_memory_mappings(kb_evidence_t *ev, uint64_t ts)
{
    kb_evidence_set_flag(ev, KB_EV_ANON_EXEC, ts);
    kb_evidence_push_seq(ev, KB_SEQ_ANON_EXEC);
    kb_evidence_set_flag(ev, KB_EV_RWX_MAPPING, ts + 1000);
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);
}

// Documents the shipped behaviour for an undeclared process: a plain anonymous-exec mapping makes it
// SUSPICIOUS (anon_exec_mapping_suspicious) and the next RWX mapping makes it BORDERLANDS.
static void test_jit_undeclared_process_memory_mappings_reach_borderlands(void)
{
    kb_evidence_init(); kb_behavior_init(); kb_scoring_init();
    kb_evidence_t *ev = kb_evidence_get_or_create(5101, 1, 1000, "undeclared", 1000000000ULL);
    jit_memory_mappings(ev, 1000000000ULL);
    jit_drive(ev);
    assert(jit_state_of(5101) == KB_STATE_BORDERLANDS);
}

static void test_jit_scoped_process_memory_mappings_alone_do_not_escalate(void)
{
    kb_evidence_init(); kb_behavior_init(); kb_scoring_init();
    kb_evidence_t *ev = kb_evidence_get_or_create(5102, 1, 1000, "java", 1000000000ULL);
    ev->jit_scoped = 1;
    jit_memory_mappings(ev, 1000000000ULL);
    jit_drive(ev);
    assert(jit_state_of(5102) < KB_STATE_SUSPICIOUS);
    assert(ev->flags & KB_EV_RWX_MAPPING);       // the evidence is still recorded, only its escalation is scoped
    assert(ev->flags & KB_EV_ANON_EXEC);
}

static void test_jit_scoped_process_still_escalates_on_other_evidence(void)
{
    kb_evidence_init(); kb_behavior_init(); kb_scoring_init();
    uint64_t ts = 1000000000ULL;
    kb_evidence_t *ev = kb_evidence_get_or_create(5103, 1, 1000, "java", ts);
    ev->jit_scoped = 1;
    jit_memory_mappings(ev, ts);
    ts += 1000000000ULL;
    kb_evidence_set_flag(ev, KB_EV_SHADOW_ACCESS, ts);           // credential read: unaffected by scoping
    kb_evidence_push_seq(ev, KB_SEQ_SHADOW_ACCESS);
    jit_drive(ev);
    assert(jit_state_of(5103) == KB_STATE_SUSPICIOUS);           // and the RWX mapping did NOT push it further
    ts += 1000000000ULL;
    kb_evidence_set_flag(ev, KB_EV_OUTBOUND_CONNECT | KB_EV_C2_CANDIDATE_PORT, ts);
    kb_evidence_push_seq(ev, KB_SEQ_OUTBOUND_CONNECT);
    kb_evidence_push_seq(ev, KB_SEQ_C2_PORT);
    jit_drive(ev);
    assert(jit_state_of(5103) >= KB_STATE_BORDERLANDS);          // a real signal still escalates, from SUSPICIOUS not from saturation
}

// Chain rules that corroborate a memory flag with another event read the raw flags.
static void test_jit_scoped_process_chain_rules_see_raw_flags(void)
{
    kb_evidence_init(); kb_behavior_init(); kb_scoring_init();
    uint64_t ts = 1000000000ULL;
    kb_evidence_t *ev = kb_evidence_get_or_create(5104, 1, 1000, "java", ts);
    ev->jit_scoped = 1;
    kb_evidence_push_seq(ev, KB_SEQ_EXEC);
    ev->first_exec_ns = ts;
    ts += 5000000000ULL;
    kb_evidence_set_flag(ev, KB_EV_EXEC_FROM_TMP, ts);
    ts += 5000000000ULL;
    kb_evidence_set_flag(ev, KB_EV_OUTBOUND_CONNECT, ts);
    kb_evidence_push_seq(ev, KB_SEQ_OUTBOUND_CONNECT);
    ts += 5000000000ULL;
    kb_evidence_set_flag(ev, KB_EV_RWX_MAPPING, ts);
    kb_evidence_push_seq(ev, KB_SEQ_RWX_MAP);
    kb_behavior_result_t r = kb_behavior_evaluate(ev);
    assert(r.new_state == KB_STATE_COMPROMISED);
    assert(r.reason == KB_REASON_KNOWN_IOC_SEQUENCE);
}

static void test_jit_scoped_process_cross_process_write_is_not_scoped(void)
{
    kb_evidence_init(); kb_behavior_init(); kb_scoring_init();
    uint64_t ts = 1000000000ULL;
    kb_evidence_t *ev = kb_evidence_get_or_create(5105, 1, 1000, "java", ts);
    ev->jit_scoped = 1;
    kb_evidence_set_flag(ev, KB_EV_PROC_MEM_WRITE, ts);
    kb_evidence_push_seq(ev, KB_SEQ_PROC_MEM_WRITE);
    kb_behavior_result_t r = kb_behavior_evaluate(ev);
    assert(r.new_state == KB_STATE_BORDERLANDS);
    assert(r.reason == KB_REASON_PROC_MEM_WRITE);
}


int main(void)
{
    printf("╔══════════════════════════════════════════════╗\n");
    printf("║   KB Core — Behavior Engine Unit Tests       ║\n");
    printf("╚══════════════════════════════════════════════╝\n\n");

    RUN_TEST(test_initialization);
    RUN_TEST(test_sequential_transitions);
    RUN_TEST(test_direct_ioc_compromised);
    RUN_TEST(test_time_window_validation);
    RUN_TEST(test_cross_process_write_from_clean_process_is_borderlands);
    RUN_TEST(test_rwx_mapping_alone_from_clean_process_is_not_borderlands);
    RUN_TEST(test_rwx_mapping_from_suspicious_process_is_borderlands);
    RUN_TEST(test_memory_event_classification);
    RUN_TEST(test_classify_exec_path);
    RUN_TEST(test_exec_flag_has_tty_bit);
    RUN_TEST(test_rapid_connect_burst);
    RUN_TEST(test_b1_shell_connect_flag_combination);
    RUN_TEST(test_process_counters_and_latched_sequence_patterns);
    RUN_TEST(test_bytes_sent_helper_is_monotone_saturating_and_dirties_counters);
    RUN_TEST(test_jit_undeclared_process_memory_mappings_reach_borderlands);
    RUN_TEST(test_jit_scoped_process_memory_mappings_alone_do_not_escalate);
    RUN_TEST(test_jit_scoped_process_still_escalates_on_other_evidence);
    RUN_TEST(test_jit_scoped_process_chain_rules_see_raw_flags);
    RUN_TEST(test_jit_scoped_process_cross_process_write_is_not_scoped);

    printf("\nAll unit tests passed successfully!\n");
    return 0;
}
