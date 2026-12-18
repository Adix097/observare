#define _POSIX_C_SOURCE 200809L
#include "processor.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "syscall/syscall.h"

#define SYS_EXECVE 59
#define SYS_OPENAT 257

struct processor {
    collector_t *collector;
    uint64_t next_seq;
    // The pending entry held until its exit arrives
    int have_entry;
    raw_event_t entry;
    int has_target;
    char target[EVENT_TARGET_MAX];
};

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

processor_t *processor_create(collector_t *c) {
    processor_t *p = calloc(1, sizeof *p);
    if (p) p->collector = c;
    return p;
}

void processor_destroy(processor_t *p) { free(p); }

// -1 = none.
static int path_arg_index(long nr) {
    if (nr == SYS_OPENAT) return 1;
    if (nr == SYS_EXECVE) return 0;
    return -1;
}

static event_type_t type_for(long nr) {
    if (nr == SYS_OPENAT) return EVENT_FILE_OPEN;
    if (nr == SYS_EXECVE) return EVENT_PROCESS_EXEC;
    return EVENT_SYSCALL_OTHER;
}

int processor_feed(processor_t *p, const raw_event_t *raw, event_t *out) {
    if (raw->kind == RAW_SYSCALL_ENTRY) {
        p->entry = *raw;
        p->have_entry = 1;
        p->has_target = 0;
        int idx = path_arg_index(raw->nr);
        if (idx >= 0) {
            p->has_target = collector_read_string(p->collector, raw->args[idx], p->target, sizeof p->target) >= 0;
        }
        return 0;
    }

    if (raw->kind != RAW_SYSCALL_EXIT || !p->have_entry) return 0;

    memset(out, 0, sizeof *out);
    out->seq = p->next_seq++;
    out->mono_ns = now_ns();
    out->tid = raw->tid;
    out->syscall_nr = p->entry.nr;
    out->syscall_name = syscall_name(p->entry.nr);
    out->type = type_for(p->entry.nr);

    int err = 0;
    if (syscall_ret_is_error(raw->ret, &err)) {
        out->result = RESULT_FAILURE;
        out->err = err;
    } else {
        out->result = RESULT_SUCCESS;
    }

    out->has_target = p->has_target;
    if (p->has_target) memcpy(out->target, p->target, sizeof out->target);
    p->have_entry = 0;
    return 1;
}