#ifndef OBSERVARE_EVENT_H
#define OBSERVARE_EVENT_H

#include <stdint.h>
#include <sys/types.h>

typedef enum {
    EVENT_SYSCALL_OTHER,
    EVENT_FILE_OPEN,
    EVENT_PROCESS_EXEC,
    EVENT_PRIVILEGE_CHANGE
} event_type_t;

typedef enum {
    RESULT_UNKNOWN,
    RESULT_SUCCESS,
    RESULT_FAILURE
} result_t;

#define EVENT_TARGET_MAX 4096

typedef struct {
    uint64_t seq; // order in which events were produced
    uint64_t mono_ns; // monotonic clock for ordering and intervals
    pid_t tid;
    event_type_t type;
    long syscall_nr;
    const char* syscall_name; // static string may be NULL
    result_t result;
    int err; // errno value when result == RESULT_FAILURE
    unsigned long long arg_flags; // openat flags (only for FILE_OPEN)
    int has_target; // 0 = no path known
    char target[EVENT_TARGET_MAX];
} event_t;

const char* event_type_str(event_type_t t);
const char* result_str(result_t r);

#endif