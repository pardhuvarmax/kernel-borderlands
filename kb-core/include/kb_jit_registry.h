// SPDX-License-Identifier: GPL-2.0
// KB Core — operator-declared JIT runtimes (docs/development/jit-scoping-design.md)
//
// kbd pushes the list from jitpolicy.yaml at connect time as one KB_WIRE_MSG_JIT_RUNTIMES frame:
//   kb_wire_header (magic u16, version u8, msg_type u8) | uint32 count | char path[64] * count
// (the same shape as the sensitive-paths and CPM registries). The frame REPLACES the registry, so a
// kbd that drops an entry also stops scoping it, and an empty frame switches the feature off.
// Matching is by the exact executable path of the exec event; an empty registry matches nothing.
#ifndef KB_JIT_REGISTRY_H
#define KB_JIT_REGISTRY_H

#include <stdint.h>

#define KB_JIT_PATH_KEY_SIZE   64
#define KB_JIT_MAX_RUNTIMES    64
#define KB_JIT_MAX_PAYLOAD     (8 + KB_JIT_MAX_RUNTIMES * KB_JIT_PATH_KEY_SIZE)

// Validate and apply a frame (payload_len bytes, header included). Returns the number of entries now
// registered (0 is valid and clears the registry), or -1 and leaves the registry unchanged when the
// frame is malformed (bad header, count above KB_JIT_MAX_RUNTIMES, truncated). Entries that are not
// absolute paths are skipped with a stderr line.
int  kb_jit_registry_apply_frame(const char *buf, uint32_t payload_len);

void kb_jit_registry_clear(void);
int  kb_jit_registry_count(void);

// 1 when exec_path equals a declared path exactly.
int  kb_jit_registry_match(const char *exec_path);

// Diagnostic only: 1 when exec_path is NOT declared but has the same basename as a declared entry
// (the usual sign of a container-view versus host-view path mismatch); *declared gets that entry.
int  kb_jit_registry_near_miss(const char *exec_path, const char **declared);

// Discovery aid, independent of the registry: the sensor logs "[JIT] candidate: ..." the first time an UNDECLARED process
// maps anonymous executable memory, once per distinct executable path, so an operator can see which paths to declare.
// A fixed table remembers the paths already reported; when it is full no further candidates are reported (bounded
// memory and log volume, by design).
#define KB_JIT_CANDIDATE_SLOTS  128
void kb_jit_candidate_reset(void);
// 1 the first time exe is seen; 0 if already reported, empty, NULL, or the table is full.
int  kb_jit_candidate_first_seen(const char *exe);

#endif
