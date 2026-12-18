#ifndef OBSERVARE_COLLECTOR_H
#define OBSERVARE_COLLECTOR_H

#include <stddef.h>
#include <sys/types.h>

typedef enum {
    RAW_SYSCALL_ENTRY,
    RAW_SYSCALL_EXIT,
    RAW_TARGET_EXITED, // exit_code is valid
    RAW_TARGET_SIGNALED // signal is valid
} raw_event_kind_t;

// what the collector saw with no interpretation
typedef struct {
    raw_event_kind_t kind;
    pid_t tid;
    long nr; // syscall number
    unsigned long long args[6];    
    long long ret;
    int exit_code;
    int signal;
} raw_event_t;

typedef struct collector collector_t;

// Launch argv[0] under tracing returns NULL on failure (error printed)
collector_t *collector_start(char *const argv[]);

// Fetch the next event into *ev
// Returns 1 = event delivered, 0 = no more events, -1 = error
// the target stays frozen until the next call
int collector_next(collector_t *c, raw_event_t *ev);

// frees the collector; kills the target if it is still alive
void collector_destroy(collector_t *c);

// Copy a NUL-terminated string from the (stopped) target into buf
// Always NUL-terminates. Returns length, or -1 if unreadable
// Result is truncated if longer than size-1
int collector_read_string(collector_t *c, unsigned long long addr, char *buf, size_t size);

#endif