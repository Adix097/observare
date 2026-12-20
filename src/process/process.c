#include "process.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PROCS 512

struct tracker {
    proc_info_t procs[MAX_PROCS];
    int count;
};

tracker_t* tracker_create(void) { return calloc(1, sizeof(tracker_t)); }
void tracker_destroy(tracker_t* t) { free(t); }

// newest record for tid 
// search from the end since tids can be reused
static proc_info_t* lookup(tracker_t* t, pid_t tid) {
    for (int i = t->count - 1; i >= 0; i--) {
        if (t->procs[i].tid == tid) return &t->procs[i];
    }
    return NULL;
}

// when full, drop the oldest DEAD record; 
// if none is dead, fail.
static proc_info_t* new_slot(tracker_t* t) {
    if (t->count < MAX_PROCS) return &t->procs[t->count++];
    for (int i = 0; i < t->count; i++) {
        if (!t->procs[i].alive) {
            memmove(
                &t->procs[i], &t->procs[i + 1],
                (size_t)(t->count - i - 1) * sizeof t->procs[0]
            );
            return &t->procs[t->count - 1];
        }
    }
    fprintf(stderr, "observare: process table full of live processes\n");
    return NULL;
}

void tracker_add_root(tracker_t* t, pid_t tid, uint64_t now_ns) {
    proc_info_t* p = new_slot(t);
    if (!p) return;
    memset(p, 0, sizeof *p);
    p->tid = tid;
    p->start_ns = now_ns;
    p->alive = 1;
}

void tracker_on_create(tracker_t* t, pid_t parent, pid_t child, uint64_t now_ns) {
    // copy the parent's data first new_slot may shift the array
    proc_info_t parent_copy;
    int have_parent = 0;
    proc_info_t* pp = lookup(t, parent);
    if (pp) { 
        parent_copy = *pp; 
        have_parent = 1; 
    }

    proc_info_t* c = new_slot(t);
    if (!c) return;
    memset(c, 0, sizeof *c);

    c->tid = child;
    c->parent_tid = parent;
    c->start_ns = now_ns;
    c->alive = 1;
    if (have_parent && parent_copy.has_exe) {
        c->has_exe = 1;
        memcpy(c->exe, parent_copy.exe, sizeof c->exe);
    }
}

void tracker_on_exec(tracker_t* t, pid_t tid, const char* exe) {
    proc_info_t* p = lookup(t, tid);
    if (!p) return;
    snprintf(p->exe, sizeof p->exe, "%s", exe);
    p->has_exe = 1;
}

void tracker_on_exit(tracker_t* t, pid_t tid) {
    proc_info_t* p = lookup(t, tid);
    if (p) p->alive = 0;
}

const proc_info_t* tracker_find(const tracker_t* t, pid_t tid) {
    for (int i = t->count - 1; i >= 0; i--) {
        if (t->procs[i].tid == tid) return &t->procs[i];
    }
    return NULL;
}

static void print_subtree(const tracker_t* t, int idx, int depth) {
    const proc_info_t* p = &t->procs[idx];
    printf(
        "%*s%d  %s%s\n", 
        depth * 4, "", 
        p->tid, p->has_exe ? p->exe : "<unknown>", 
        p->alive ? "" : "  (exited)"
    );
    for (int i = 0; i < t->count; i++) {
        if (
            i != idx && 
            t->procs[i].parent_tid == p->tid && 
            t->procs[i].start_ns >= p->start_ns
        ) print_subtree(t, i, depth + 1);
    }
}

void tracker_print_tree(const tracker_t* t) {
    for (int i = 0; i < t->count; i++) {
        if (t->procs[i].parent_tid == 0) print_subtree(t, i, 0);
    }
}

const proc_info_t* tracker_parent(const tracker_t* t, pid_t tid) {
    const proc_info_t* p = tracker_find(t, tid);
    if (!p || p->parent_tid == 0) return NULL;
    return tracker_find(t, p->parent_tid);
}