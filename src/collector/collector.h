#ifndef OBSERVARE_COLLECTOR_H
#define OBSERVARE_COLLECTOR_H

#include <stddef.h>
#include <sys/types.h>

typedef enum {
    RAW_SYSCALL_ENTRY,
    RAW_SYSCALL_EXIT,
    RAW_TARGET_EXITED, 
    RAW_TARGET_SIGNALED,
    RAW_PROCESS_CREATED, // tid = parent, child_tid = new thread
    RAW_THREAD_EXITED     
} raw_event_kind_t;

// what the collector saw with no interpretation
typedef struct {
    raw_event_kind_t kind;
    pid_t tid;
    pid_t child_tid; // only for RAW_PROCESS_CREATED
    long nr; // syscall number
    unsigned long long args[6];
    long long ret;
    int exit_code;
    int signal;
} raw_event_t;

typedef struct collector collector_t;

// Launch argv[0] under tracing returns NULL on failure (error printed)
collector_t* collector_start(char* const argv[]);

// Fetch the next event into *ev
// Returns 1 = event delivered, 0 = no more events, -1 = error
// The thread that produced the event stays frozen until the next call
int collector_next(collector_t* c, raw_event_t* ev);

// copy a NUL-terminated string from thread tid's memory into buf
// only valid while that thread is stopped always NUL-terminates
// returns length or -1 if unreadable truncates at size - 1
int collector_read_string(collector_t* c, pid_t tid, unsigned long long addr, char* buf, size_t size);

// frees the collector and kills any targets still alive
void collector_destroy(collector_t* c);

#endif