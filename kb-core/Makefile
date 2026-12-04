# KB Core Makefile — All 6 Hooks

OUTPUT     := .output
BUILD      := build

COLLECTORS := userspace/collectors
SENSOR      := userspace/sensor
BEHAVIOR    := userspace/behavior
BRIDGE      := userspace/bridge

BPFTOOL    := $(shell which bpftool)
CLANG      := clang

ARCH       := $(shell uname -m | \
               sed 's/x86_64/x86/' | \
               sed 's/aarch64/arm64/')

LIBBPF     := ../libbpf/src/libbpf.a

INCLUDES := \
    -I$(OUTPUT) \
    -Iinclude \
    -I$(BRIDGE) \
    -I../libbpf/include/uapi

# Optional: directory holding libbpf's installed headers (the one containing
# bpf/bpf_helpers.h). Not needed where libbpf-dev is installed system-wide;
# CI uses it with the vendored libbpf (`make -C libbpf/src DESTDIR=... install_headers`)
# because the repo's libbpf/ checkout only has the headers under libbpf/src/.
LIBBPF_INCLUDE ?=
ifneq ($(LIBBPF_INCLUDE),)
INCLUDES += -I$(LIBBPF_INCLUDE)
endif
# Userspace binary hardening (BPF_CFLAGS below is a separate flag set —
# these are userspace-only mitigations; most are meaningless/rejected by
# `clang -target bpf`). _FORTIFY_SOURCE requires -O1+ to take effect.
HARDEN_CFLAGS := -O2 \
                  -D_FORTIFY_SOURCE=3 \
                  -fstack-protector-strong \
                  -fstack-clash-protection \
                  -fPIE
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now

# Telemetry transport — docs/architecture/cross-kernel-portability.md's
# Ring Buffer (preferred, default) -> Perf Event Buffer (fallback) policy.
# BPF_MAP_TYPE_RINGBUF needs kernel 5.8+; set KB_USE_PERFBUF=1 to build a
# kbd_sensor targeting older kernels instead (e.g. `make KB_USE_PERFBUF=1
# kbd_sensor`). This is a build-time choice, not runtime auto-detection —
# see the KB_USE_PERFBUF comment in ebpf/kbd_sensor.bpf.c for why the two
# transports can't coexist in one compiled object. Propagated to BOTH the
# BPF compile and the userspace loader compile, which must always agree.
KB_USE_PERFBUF ?= 0

CFLAGS     := -g -Wall $(INCLUDES) $(HARDEN_CFLAGS) -DKB_USE_PERFBUF=$(KB_USE_PERFBUF)
LDFLAGS    := $(HARDEN_LDFLAGS)
BPF_CFLAGS := -g -O2 -target bpf \
              -D__TARGET_ARCH_$(ARCH) -DKB_USE_PERFBUF=$(KB_USE_PERFBUF) $(INCLUDES)

HOOKS := kb_process kb_syscall kb_privilege \
         kb_file kb_network kb_memory \
         kbd_sensor

BINARIES := $(addprefix $(BUILD)/,$(HOOKS))

.PHONY: all clean vmlinux

all: $(BINARIES)

# ────────────────────────────────────────────────────────────
# Generate vmlinux.h
# ────────────────────────────────────────────────────────────

vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux \
		format c > include/vmlinux.h

# ────────────────────────────────────────────────────────────
# Generic eBPF Rules
# ────────────────────────────────────────────────────────────

$(OUTPUT)/%.bpf.o: ebpf/%.bpf.c include/vmlinux.h
	@mkdir -p $(OUTPUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OUTPUT)/%.skel.h: $(OUTPUT)/%.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD):
	@mkdir -p $(BUILD)

# ────────────────────────────────────────────────────────────
# Userspace Collectors
# ────────────────────────────────────────────────────────────

$(BUILD)/kb_process: $(COLLECTORS)/kb_process.c $(OUTPUT)/kb_process.skel.h | $(BUILD)
	$(CLANG) $(CFLAGS) $(LDFLAGS) $< $(LIBBPF) -lelf -lz -o $@

$(BUILD)/kb_syscall: $(COLLECTORS)/kb_syscall.c $(OUTPUT)/kb_syscall.skel.h | $(BUILD)
	$(CLANG) $(CFLAGS) $(LDFLAGS) $< $(LIBBPF) -lelf -lz -lm -o $@

$(BUILD)/kb_privilege: $(COLLECTORS)/kb_privilege.c $(OUTPUT)/kb_privilege.skel.h | $(BUILD)
	$(CLANG) $(CFLAGS) $(LDFLAGS) $< $(LIBBPF) -lelf -lz -o $@

$(BUILD)/kb_file: $(COLLECTORS)/kb_file.c $(OUTPUT)/kb_file.skel.h | $(BUILD)
	$(CLANG) $(CFLAGS) $(LDFLAGS) $< $(LIBBPF) -lelf -lz -o $@

$(BUILD)/kb_network: $(COLLECTORS)/kb_network.c $(OUTPUT)/kb_network.skel.h | $(BUILD)
	$(CLANG) $(CFLAGS) $(LDFLAGS) $< $(LIBBPF) -lelf -lz -o $@

$(BUILD)/kb_memory: $(COLLECTORS)/kb_memory.c $(OUTPUT)/kb_memory.skel.h | $(BUILD)
	$(CLANG) $(CFLAGS) $(LDFLAGS) $< $(LIBBPF) -lelf -lz -o $@

# ────────────────────────────────────────────────────────────
# Unified Sensor
# ────────────────────────────────────────────────────────────

SENSOR_SRCS := \
    $(SENSOR)/kbd_sensor.c \
    $(SENSOR)/kb_sha256.c \
    $(SENSOR)/elf_symbols.c \
    $(BEHAVIOR)/kb_scoring.c \
    $(BEHAVIOR)/kb_evidence.c \
    $(BEHAVIOR)/kb_behavior.c \
    $(BEHAVIOR)/kb_rules.c \
    $(BEHAVIOR)/kb_jit_registry.c \
    $(BRIDGE)/kb_bridge.c \
    $(BRIDGE)/kb_frame_drain.c

$(BUILD)/kbd_sensor: $(SENSOR_SRCS) $(OUTPUT)/kbd_sensor.skel.h | $(BUILD)
	$(CLANG) $(CFLAGS) $(LDFLAGS) $(SENSOR_SRCS) \
	    $(LIBBPF) -lelf -lz -lm -o $@

# ────────────────────────────────────────────────────────────
# Convenience Targets
# ────────────────────────────────────────────────────────────

kb_process:    $(BUILD)/kb_process
kb_syscall:    $(BUILD)/kb_syscall
kb_privilege:  $(BUILD)/kb_privilege
kb_file:       $(BUILD)/kb_file
kb_network:    $(BUILD)/kb_network
kb_memory:     $(BUILD)/kb_memory
kbd_sensor:    $(BUILD)/kbd_sensor

# ────────────────────────────────────────────────────────────
# Clean
# ────────────────────────────────────────────────────────────

clean:
	rm -rf $(OUTPUT) $(BUILD)