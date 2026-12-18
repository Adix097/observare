#include <stdio.h>
#include <string.h>

#include "collector/collector.h"
#include "syscall/syscall.h"

#define SYS_OPENAT 257

static const char *name_of(long nr) {
    const char *n = syscall_name(nr);
    return n ? n : "unknown";
}

static void print_entry(collector_t *c, const raw_event_t *ev) {
    printf("ENTRY %s (%ld)\n", name_of(ev->nr), ev->nr);

    // The target is frozen here so reading its memory is safe
    if (ev->nr == SYS_OPENAT) {
        char path[4096];
        int n = collector_read_string(c, ev->args[1], path, sizeof path);
        printf("\tpath: %s\n", n < 0 ? "<unreadable>" : path);
    }
}

static void print_exit(const raw_event_t *ev) {
    int err = 0;
    int failed = syscall_ret_is_error(ev->ret, &err);

    printf("EXIT  %s (%ld) ret=%lld %s", name_of(ev->nr), ev->nr, ev->ret, failed ? "FAILED" : "ok");
    if (failed) printf(" (%s)", strerror(err));
    printf("\n");
}

int main(int argc, char **argv) {
    int i = 1;
    if (i < argc && strcmp(argv[i], "--") == 0) i++;
    if (i >= argc) {
        fprintf(stderr, "usage: %s -- PROGRAM [ARGS...]\n", argv[0]);
        return 2;
    }

    collector_t *c = collector_start(&argv[i]);
    if (!c) return 1;

    raw_event_t ev;
    int rc;
    while ((rc = collector_next(c, &ev)) == 1) {
        switch (ev.kind) {
            case RAW_SYSCALL_ENTRY: print_entry(c, &ev); break;
            case RAW_SYSCALL_EXIT: print_exit(&ev); break;
            case RAW_TARGET_EXITED: printf("target exited with %d\n", ev.exit_code); break;
            case RAW_TARGET_SIGNALED: printf("target killed by signal %d\n", ev.signal); break;
        }
    }
    collector_destroy(c);
    return rc < 0 ? 1 : 0;
}
