#include <stdio.h>
#include <string.h>
#include "collector/collector.h"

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
            case RAW_SYSCALL_ENTRY: printf("ENTRY nr=%ld\n", ev.nr); break;
            case RAW_SYSCALL_EXIT: printf("EXIT  nr=%ld ret=%lld\n", ev.nr, ev.ret); break;
            case RAW_TARGET_EXITED: printf("target exited with %d\n", ev.exit_code); break;
            case RAW_TARGET_SIGNALED: printf("target killed by signal %d\n", ev.signal); break;
        }
    }
    
    collector_destroy(c);
    return rc < 0 ? 1 : 0;
}