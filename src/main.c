#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "cli/cli.h"
#include "collector/collector.h"
#include "detection/detection.h"
#include "events/event.h"
#include "events/processor.h"
#include "lua/lua_engine.h"
#include "process/process.h"

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void print_event(const event_t* e) {
    if (e->type == EVENT_SYSCALL_OTHER) return;
    printf(
        "[EVENT #%llu] %s %s", 
        (unsigned long long)e->seq, 
        event_type_str(e->type), 
        result_str(e->result)
    );
    if (e->result == RESULT_FAILURE) printf(" (%s)", strerror(e->err));
    printf("\n  tid:  %d\n  path: %s\n", e->tid, e->has_target ? e->target : "<unknown>");
}

static int ends_with_lua(const struct dirent* d) {
    size_t n = strlen(d->d_name);
    return n > 4 && strcmp(d->d_name + n - 4, ".lua") == 0;
}

// load a single file (alphabetical order)
static void load_rules(lua_engine_t* lua, const char* path, int quiet) {
    struct stat st;
    if (stat(path, &st) != 0) {
        perror(path);
        return;
    }

    if (!S_ISDIR(st.st_mode)) {
        int n = lua_engine_load_file(lua, path);
        if (n >= 0 && !quiet) printf("[INFO] loaded %d Lua rule(s) from %s\n", n, path);
        return;
    }

    struct dirent** list = NULL;
    int count = scandir(path, &list, ends_with_lua, alphasort);
    if (count < 0) {
        perror(path);
        return;
    }
    for (int i = 0; i < count; i++) {
        char full[4096];
        snprintf(full, sizeof full, "%s/%s", path, list[i]->d_name);
        int n = lua_engine_load_file(lua, full);
        if (n >= 0 && !quiet) printf("[INFO] loaded %d Lua rule(s) from %s\n", n, full);
        free(list[i]);
    }
    free(list);
}

int main(int argc, char** argv) {
    cli_options_t opt;
    int pr = cli_parse(argc, argv, &opt);
    if (pr != 0) return pr < 0 ? 2 : 0;

    collector_t* c = collector_start(opt.target_argv);
    if (!c) return 1;
    processor_t* p = processor_create(c);
    tracker_t* tr = tracker_create();
    lua_engine_t* lua = lua_engine_create();
    if (!p || !tr || !lua) {
        lua_engine_destroy(lua);
        processor_destroy(p);
        tracker_destroy(tr);
        collector_destroy(c);
        return 1;
    }
    if (opt.rules_path) load_rules(lua, opt.rules_path, opt.quiet);

    raw_event_t raw;
    event_t ev;
    int rc;
    int root_added = 0;
    int target_status = 0;
    while ((rc = collector_next(c, &raw)) == 1) {
        if (!root_added) {
            tracker_add_root(tr, raw.tid, now_ns());
            root_added = 1;
        }

        if (raw.kind == RAW_PROCESS_CREATED) {
            tracker_on_create(tr, raw.tid, raw.child_tid, now_ns());
            if (opt.verbose) printf("[INFO] process %d created %d\n", raw.tid, raw.child_tid);
        } else if (
            raw.kind == RAW_THREAD_EXITED || 
            raw.kind == RAW_TARGET_EXITED ||
            raw.kind == RAW_TARGET_SIGNALED
        ) {       
            tracker_on_exit(tr, raw.tid);
        }

        if (raw.kind == RAW_TARGET_EXITED) target_status = raw.exit_code;
        else if (raw.kind == RAW_TARGET_SIGNALED) target_status = 128 + raw.signal;

        if (!opt.quiet) {
            if (raw.kind == RAW_TARGET_EXITED) printf("[INFO] target exited with %d\n", raw.exit_code);
            else if (raw.kind == RAW_TARGET_SIGNALED) printf("[INFO] target killed by signal %d\n", raw.signal);
        }

        if (processor_feed(p, &raw, &ev)) {
            // only a SUCCESSFUL exec changes a process's executable
            if (
                ev.type == EVENT_PROCESS_EXEC && 
                ev.result == RESULT_SUCCESS &&
                ev.has_target
            ) {
                tracker_on_exec(tr, ev.tid, ev.target);
            }

            if (opt.show_events && !opt.quiet) print_event(&ev);

            alert_t al;
            if (detection_evaluate(&ev, tr, &al)) alert_print(&al, opt.color);
            if (lua_engine_evaluate(lua, &ev, tr, &al)) alert_print(&al, opt.color);
        }
    }

    if (!opt.quiet) {
        printf("\n[INFO] process tree:\n");
        tracker_print_tree(tr);
    }

    lua_engine_destroy(lua);
    tracker_destroy(tr);
    processor_destroy(p);
    collector_destroy(c);
    if (rc < 0) return 1;

    // Exit 127 is ambiguous a child pipe can distinguish exec failures later
    if (target_status == 127 && !opt.quiet) {
        fprintf(stderr, "observare: target could not be started (exit 127)\n");
    }
    return target_status;
}
