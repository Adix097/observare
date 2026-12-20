#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "collector/collector.h"
#include "events/event.h"
#include "events/processor.h"
#include "process/process.h"
#include "detection/detection.h"
#include "lua/lua_engine.h"

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void print_event(const event_t* e) {
    if (e->type == EVENT_SYSCALL_OTHER) return;

    printf("[EVENT #%llu] %s %s", (unsigned long long)e->seq, event_type_str(e->type), result_str(e->result));
    if (e->result == RESULT_FAILURE) printf(" (%s)", strerror(e->err));
    printf("\n\ttid: %d\n\tpath: %s\n", e->tid, e->has_target ? e->target : "<unknown>");
}

int main(int argc, char** argv) {
    const char* rules_path = NULL;
    int i = 1;
    if (i + 1 < argc && strcmp(argv[i], "--rules") == 0) {
        rules_path = argv[i + 1];
        i += 2;
    }
    if (i < argc && strcmp(argv[i], "--") == 0) {
        i++;
    }
    if (i >= argc) {
        fprintf(stderr, "usage: %s [--rules FILE] -- PROGRAM [ARGS...]\n", argv[0]);
        return 2;
    }

    collector_t* c = collector_start(&argv[i]);
    if (!c) return 1;
    processor_t* p = processor_create(c);
    tracker_t* tr = tracker_create();
    
    lua_engine_t* lua = lua_engine_create();
    if (lua && rules_path) {
        int n = lua_engine_load_file(lua, rules_path);
        if (n >= 0) printf("[INFO] loaded %d Lua rule(s) from %s\n", n, rules_path);
    }
    if (!p || !tr) {
        lua_engine_destroy(lua);
        processor_destroy(p);
        tracker_destroy(tr);
        collector_destroy(c);
        return 1;
    }

    raw_event_t raw;
    event_t ev;
    int rc;
    int root_added = 0;
    while ((rc = collector_next(c, &raw)) == 1) {
        if (!root_added) {
            tracker_add_root(tr, raw.tid, now_ns());
            root_added = 1;
        }

        if (raw.kind == RAW_PROCESS_CREATED) {
            tracker_on_create(tr, raw.tid, raw.child_tid, now_ns());
        } else if (
            raw.kind == RAW_THREAD_EXITED ||
            raw.kind == RAW_TARGET_EXITED ||
            raw.kind == RAW_TARGET_SIGNALED
        ) {
            tracker_on_exit(tr, raw.tid);
        }

        if (raw.kind == RAW_TARGET_EXITED) printf("[INFO] target exited with %d\n", raw.exit_code);
        else if (raw.kind == RAW_TARGET_SIGNALED) printf("[INFO] target killed by signal %d\n", raw.signal);

        if (processor_feed(p, &raw, &ev)) {
            if (
                ev.type == EVENT_PROCESS_EXEC && 
                ev.result == RESULT_SUCCESS && 
                ev.has_target
            ) tracker_on_exec(tr, ev.tid, ev.target);
            
            print_event(&ev);
            alert_t al;
            if (detection_evaluate(&ev, tr, &al)) alert_print(&al);
            if (lua && lua_engine_evaluate(lua, &ev, tr, &al)) alert_print(&al);
        }
    }

    printf("\n[INFO] process tree:\n");
    tracker_print_tree(tr);

    lua_engine_destroy(lua);
    tracker_destroy(tr);
    processor_destroy(p);
    collector_destroy(c);
    return rc < 0 ? 1 : 0;
}
