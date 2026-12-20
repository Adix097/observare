#define _POSIX_C_SOURCE 200809L
#include "processor.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "syscall/syscall.h"

#define SYS_EXECVE 59
#define SYS_OPENAT 257
#define MAX_PENDING 256
#define SYS_SETUID 105

// one in-flight syscall (entry seen, exit not yet) per thread
typedef struct {
    int used;
    pid_t tid;
    raw_event_t entry;
    int has_target;
    char target[EVENT_TARGET_MAX];
} pending_t;

struct processor {
    collector_t* collector;
    uint64_t next_seq;
    pending_t pending[MAX_PENDING];
};

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

processor_t* processor_create(collector_t* c) {
    processor_t* p = calloc(1, sizeof *p);
    if (p) p->collector = c;
    return p;
}

void processor_destroy(processor_t* p) { free(p); }

static pending_t* find_pending(processor_t* p, pid_t tid) {
    for (int i = 0; i < MAX_PENDING; i++)
        if (p->pending[i].used && p->pending[i].tid == tid) return &p->pending[i];
    return NULL;
}

static pending_t* alloc_pending(processor_t* p, pid_t tid) {
    pending_t* s = find_pending(p, tid);
    if (s) return s;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (!p->pending[i].used) {
            p->pending[i].used = 1;
            p->pending[i].tid = tid;
            return &p->pending[i];
        }
    }
    return NULL; // full, this event is dropped
}

// -1 = none.
static int path_arg_index(long nr) {
    if (nr == SYS_OPENAT) return 1;
    if (nr == SYS_EXECVE) return 0;
    return -1;
}

static event_type_t type_for(long nr) {
    if (nr == SYS_OPENAT) return EVENT_FILE_OPEN;
    if (nr == SYS_EXECVE) return EVENT_PROCESS_EXEC;
    if (nr == SYS_SETUID) return EVENT_PRIVILEGE_CHANGE;
    return EVENT_SYSCALL_OTHER;
}

int processor_feed(processor_t* p, const raw_event_t* raw, event_t* out) {
    if (raw->kind == RAW_SYSCALL_ENTRY) {
        pending_t* s = alloc_pending(p, raw->tid);
        if (!s) return 0;
        s->entry = *raw;
        s->has_target = 0;
        int idx = path_arg_index(raw->nr);
        if (idx >= 0) {
            s->has_target = collector_read_string(
                p->collector, raw->tid,
                raw->args[idx], s->target,
                sizeof s->target
            ) >= 0;
        }
        return 0;
    }

    if (raw->kind == RAW_PROCESS_CREATED) return 0;

    if (raw->kind != RAW_SYSCALL_EXIT) {
        // drop any half-finished syscall
        pending_t* s = find_pending(p, raw->tid);
        if (s) s->used = 0;
        return 0;
    }

    pending_t* s = find_pending(p, raw->tid);
    if (!s) return 0; 

    memset(out, 0, offsetof(event_t, target)); // everything before target
    out->target[0] = '\0';
    out->seq = p->next_seq++;
    out->mono_ns = now_ns();
    out->tid = raw->tid;
    out->syscall_nr = s->entry.nr;
    out->syscall_name = syscall_name(s->entry.nr);
    out->type = type_for(s->entry.nr);

    int err = 0;
    if (syscall_ret_is_error(raw->ret, &err)) {
        out->result = RESULT_FAILURE;
        out->err = err;
    } else {
        out->result = RESULT_SUCCESS;
    }

    if (out->type == EVENT_PRIVILEGE_CHANGE) out->arg_flags = s->entry.args[0];
    out->arg_flags = s->entry.args[2]; // openat: flags is the 3rd argument
    out->has_target = s->has_target;
    if (s->has_target) snprintf(out->target, sizeof out->target, "%s", s->target);
    s->used = 0;
    return 1;
}