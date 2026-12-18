#include <stdio.h>
#include <string.h>
#include "collector/collector.h"
#include "syscall/syscall.h"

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
            case RAW_SYSCALL_ENTRY: {
                if (ev.nr == 257) { 
                    char p[4096]; 
                    int n = collector_read_string(c, ev.args[1], p, sizeof p); 
                    printf("\tpath: %s\n", n < 0 ? "<unreadable>" : p); 
                }
                
                printf("ENTRY %s (%ld)\n", syscall_name(ev.nr) ? syscall_name(ev.nr) : "unknown", ev.nr); 
                break;
            }
            case RAW_SYSCALL_EXIT: {
                int e = 0; 
                int bad = syscall_ret_is_error(ev.ret, &e); 
                printf(
                    "EXIT  %s (%ld) ret=%lld %s", 
                    syscall_name(ev.nr) ? syscall_name(ev.nr) : "unknown", 
                    ev.nr, 
                    ev.ret, 
                    bad ? "FAILED" : "ok"
                ); 
                
                if (bad) {
                    printf(" (%s)", strerror(e)); 
                    printf("\n");
                }

                break;
            }
            case RAW_TARGET_EXITED: printf("target exited with %d\n", ev.exit_code); break;
            case RAW_TARGET_SIGNALED: printf("target killed by signal %d\n", ev.signal); break;
        }
    }
    
    collector_destroy(c);
    return rc < 0 ? 1 : 0;
}