#ifndef OBSERVARE_PROCESS_H
#define OBSERVARE_PROCESS_H

#include <stdint.h>
#include <sys/types.h>

#define PROC_EXE_MAX 4096

typedef struct {
    pid_t tid;
    pid_t parent_tid; // 0 for the root target
    uint64_t start_ns;
    int alive;
    int has_exe; // 0 = executable not known yet
    char exe[PROC_EXE_MAX];
} proc_info_t;

typedef struct tracker tracker_t;

tracker_t* tracker_create(void);
void tracker_destroy(tracker_t* t);

// the root target exists from the start; its exe is learned on its first exec
void tracker_add_root(tracker_t* t, pid_t tid, uint64_t now_ns);

// parent created child the child inherits the parent's executable
void tracker_on_create(tracker_t* t, pid_t parent, pid_t child, uint64_t now_ns);

// SUCCESSFUL execve replaced the program failed execs must not call this
void tracker_on_exec(tracker_t* t, pid_t tid, const char* exe);

// mark dead but keep the record
void tracker_on_exit(tracker_t* t, pid_t tid);

// newest live record for tid, or NULL pointer valid until the next tracker call
const proc_info_t* tracker_find(const tracker_t* t, pid_t tid);

void tracker_print_tree(const tracker_t* t);

// Parent of tid, or NULL if tid is the root or unknown
const proc_info_t* tracker_parent(const tracker_t* t, pid_t tid);

#endif