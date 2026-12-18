#include <stdio.h>
#include <string.h>

#include "collector/collector.h"
#include "events/event.h"
#include "events/processor.h"

static void print_event(const event_t *e) {
    if (e->type == EVENT_SYSCALL_OTHER) return;

    printf("[EVENT #%llu] %s %s", (unsigned long long)e->seq, event_type_str(e->type), result_str(e->result));
    if (e->result == RESULT_FAILURE) printf(" (%s)", strerror(e->err));
    printf("\n\ttid: %d\n\tpath: %s\n", e->tid, e->has_target ? e->target : "<unknown>");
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
    processor_t *p = processor_create(c);
    if (!p) {
        collector_destroy(c);
        return 1;
    }

    raw_event_t raw;
    event_t ev;
    int rc;
    while ((rc = collector_next(c, &raw)) == 1) {
        if (raw.kind == RAW_TARGET_EXITED)  printf("[INFO] target exited with %d\n", raw.exit_code);
        else if (raw.kind == RAW_TARGET_SIGNALED) printf("[INFO] target killed by signal %d\n", raw.signal);
        else if (raw.kind == RAW_PROCESS_CREATED) printf("[INFO] process %d created %d\n", raw.tid, raw.child_tid);
        if (processor_feed(p, &raw, &ev)) print_event(&ev);
    }

    processor_destroy(p);
    collector_destroy(c);
    return rc < 0 ? 1 : 0;
}
