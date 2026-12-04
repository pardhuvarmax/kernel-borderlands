// SPDX-License-Identifier: GPL-2.0
#include <stdio.h>
#include <string.h>
#include "../../include/kb_jit_registry.h"
#include "../bridge/kb_bridge.h"

static char registry[KB_JIT_MAX_RUNTIMES][KB_JIT_PATH_KEY_SIZE];
static int  registry_count;

void kb_jit_registry_clear(void)
{
    memset(registry, 0, sizeof(registry));
    registry_count = 0;
}

int kb_jit_registry_count(void)
{
    return registry_count;
}

int kb_jit_registry_apply_frame(const char *buf, uint32_t payload_len)
{
    if (!buf || payload_len < 8)
        return -1;
    uint16_t magic = (uint16_t)((uint8_t)buf[0] | ((uint8_t)buf[1] << 8));
    uint8_t version = (uint8_t)buf[2];
    uint8_t msg_type = (uint8_t)buf[3];
    if (magic != KB_WIRE_MAGIC || version != KB_WIRE_VERSION || msg_type != KB_WIRE_MSG_JIT_RUNTIMES)
        return -1;

    uint32_t count = (uint32_t)((uint8_t)buf[4] | ((uint8_t)buf[5] << 8) | ((uint8_t)buf[6] << 16) |
                                ((uint32_t)(uint8_t)buf[7] << 24));
    if (count > KB_JIT_MAX_RUNTIMES)
        return -1;                                   // never truncate silently: a partial list would be a silent half-policy
    if ((uint64_t)payload_len < 8 + (uint64_t)count * KB_JIT_PATH_KEY_SIZE)
        return -1;

    char fresh[KB_JIT_MAX_RUNTIMES][KB_JIT_PATH_KEY_SIZE];
    int n = 0;
    for (uint32_t i = 0; i < count; i++) {
        char key[KB_JIT_PATH_KEY_SIZE];
        memcpy(key, buf + 8 + (size_t)i * KB_JIT_PATH_KEY_SIZE, KB_JIT_PATH_KEY_SIZE);
        key[KB_JIT_PATH_KEY_SIZE - 1] = '\0';        // the buffer crossed a process boundary
        if (key[0] != '/') {
            fprintf(stderr, "[JIT] ignoring declared runtime %.40s: not an absolute path\n", key);
            continue;
        }
        memset(fresh[n], 0, KB_JIT_PATH_KEY_SIZE);
        strncpy(fresh[n], key, KB_JIT_PATH_KEY_SIZE - 1);
        n++;
    }
    memset(registry, 0, sizeof(registry));
    memcpy(registry, fresh, (size_t)n * KB_JIT_PATH_KEY_SIZE);
    registry_count = n;
    return n;
}

int kb_jit_registry_match(const char *exec_path)
{
    if (!exec_path || registry_count == 0)
        return 0;
    for (int i = 0; i < registry_count; i++)
        if (strncmp(exec_path, registry[i], KB_JIT_PATH_KEY_SIZE) == 0)
            return 1;
    return 0;
}

static const char *base_of(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

int kb_jit_registry_near_miss(const char *exec_path, const char **declared)
{
    if (!exec_path || registry_count == 0 || kb_jit_registry_match(exec_path))
        return 0;
    const char *b = base_of(exec_path);
    if (!*b)
        return 0;
    for (int i = 0; i < registry_count; i++) {
        if (strcmp(b, base_of(registry[i])) == 0) {
            if (declared)
                *declared = registry[i];
            return 1;
        }
    }
    return 0;
}

static char candidates[KB_JIT_CANDIDATE_SLOTS][KB_JIT_PATH_KEY_SIZE];
static int  candidate_count;

void kb_jit_candidate_reset(void)
{
    memset(candidates, 0, sizeof(candidates));
    candidate_count = 0;
}

int kb_jit_candidate_first_seen(const char *exe)
{
    if (!exe || !*exe)
        return 0;
    for (int i = 0; i < candidate_count; i++)
        if (strncmp(candidates[i], exe, KB_JIT_PATH_KEY_SIZE - 1) == 0)
            return 0;
    if (candidate_count >= KB_JIT_CANDIDATE_SLOTS)
        return 0;
    strncpy(candidates[candidate_count], exe, KB_JIT_PATH_KEY_SIZE - 1);
    candidate_count++;
    return 1;
}
