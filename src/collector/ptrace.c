#define _GNU_SOURCE
#include "collector.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#define MAX_THREADS 256

typedef struct {
    pid_t tid;
    int in_syscall;             
    int resume_sig; // unused slot for future use
    int awaiting_initial_stop; // child announced by parent SIGSTOP not seen yet
} thread_t;

struct collector {
    pid_t root;
    thread_t threads[MAX_THREADS];
    int nthreads;
    pid_t last_tid; // thread to resume on the next call
};

static thread_t* find_thread(collector_t* c, pid_t tid) {
    for (int i = 0; i < c->nthreads; i++) {
        if (c->threads[i].tid == tid) return &c->threads[i];
    }
    return NULL;
}

static thread_t* add_thread(collector_t* c, pid_t tid, int in_syscall, int awaiting) {
    if (c->nthreads >= MAX_THREADS) {
        fprintf(
            stderr, "observare: thread table full (%d); cannot track tid %d\n",
            MAX_THREADS, tid
        );
        return NULL;
    }

    thread_t* t = &c->threads[c->nthreads++];
    memset(t, 0, sizeof *t);
    t->tid = tid;
    t->in_syscall = in_syscall;
    t->awaiting_initial_stop = awaiting;
    return t;
}

static void remove_thread(collector_t* c, pid_t tid) {
    for (int i = 0; i < c->nthreads; i++) {
        if (c->threads[i].tid == tid) {
            c->threads[i] = c->threads[--c->nthreads]; // swap with last
            return;
        }
    }
}

// resume a stopped thread until its next syscall stop 
// errors are ignored
static void resume(pid_t tid, int sig) {
    ptrace(PTRACE_SYSCALL, tid, 0, sig);
}

// x86_64-specific
static int read_syscall_regs(pid_t tid, raw_event_t* ev, int is_exit) {
    struct user_regs_struct r;
    if (ptrace(PTRACE_GETREGS, tid, 0, &r) < 0) return -1;

    ev->nr = (long)r.orig_rax;
    if (is_exit) {
        ev->ret = (long long)r.rax;
    } else {
        ev->args[0] = r.rdi; ev->args[1] = r.rsi; ev->args[2] = r.rdx;
        ev->args[3] = r.r10; ev->args[4] = r.r8;  ev->args[5] = r.r9;
    }
    return 0;
}

collector_t* collector_start(char* const argv[]) {
    collector_t* c = calloc(1, sizeof *c);
    if (!c) { 
        perror("calloc"); 
        return NULL; 
    }

    pid_t pid = fork();
    if (pid < 0) { 
        perror("fork");
        free(c); 
        return NULL; 
    }

    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        execvp(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }

    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        perror("waitpid"); free(c); return NULL;
    }

    long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, opts) < 0) {
        perror("PTRACE_SETOPTIONS");
        kill(pid, SIGKILL); 
        waitpid(pid, &status, 0);
        free(c); 
        return NULL;
    }
    c->root = pid;
    add_thread(c, pid, 0, 0);
    c->last_tid = pid;
    return c;
}

int collector_next(collector_t* c, raw_event_t* ev) {
    memset(ev, 0, sizeof *ev);

    // only now let the previous thread continue
    if (c->last_tid != 0) {
        if (find_thread(c, c->last_tid)) resume(c->last_tid, 0);
        c->last_tid = 0;
    }

    while (c->nthreads > 0) {
        int status;
        pid_t tid = waitpid(-1, &status, __WALL); // any traced thread
        if (tid < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) return 0;
            perror("waitpid");
            return -1;
        }
        thread_t* t = find_thread(c, tid);

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            ev->tid = tid;
            if (tid == c->root) {
                if (WIFEXITED(status)) {
                    ev->kind = RAW_TARGET_EXITED;
                    ev->exit_code = WEXITSTATUS(status);
                } else {
                    ev->kind = RAW_TARGET_SIGNALED;
                    ev->signal = WTERMSIG(status);
                }
            } else {
                ev->kind = RAW_THREAD_EXITED;
            }
            if (t) remove_thread(c, tid);
            return 1;
        }

        if (!WIFSTOPPED(status)) continue;

        if (!t) {
            // child's first stop arrived before the parent's fork event
            // it starts inside its own clone/fork syscall exit
            if (!add_thread(c, tid, 0, 0)) {
                kill(tid, SIGKILL);
                return -1;
            }
            resume(tid, 0); // swallow the initial SIGSTOP
            continue;
        }

        int event = status >> 16;
        if (event) {
            if (
                event == PTRACE_EVENT_FORK || 
                event == PTRACE_EVENT_VFORK ||
                event == PTRACE_EVENT_CLONE
            ) {
                unsigned long msg = 0;
                ptrace(PTRACE_GETEVENTMSG, tid, 0, &msg);
                pid_t child = (pid_t)msg;
                if (!find_thread(c, child) && !add_thread(c, child, 0, 1)) return -1;
                ev->kind = RAW_PROCESS_CREATED;
                ev->tid = tid;
                ev->child_tid = child;
                c->last_tid = tid; // lazy resume will unfreeze the parent
                return 1;
            }
            resume(tid, 0); // other event stops are never forwarded
            continue;
        }

        int sig = WSTOPSIG(status);
        if (sig == (SIGTRAP | 0x80)) { // syscall stop
            int is_exit = t->in_syscall;
            if (read_syscall_regs(tid, ev, is_exit) < 0) {
                if (errno == ESRCH) continue; // thread vanished
                perror("PTRACE_GETREGS");
                return -1;
            }
            ev->kind = is_exit ? RAW_SYSCALL_EXIT : RAW_SYSCALL_ENTRY;
            ev->tid = tid;
            t->in_syscall = !is_exit;
            c->last_tid = tid;
            return 1;
        }

        if (t->awaiting_initial_stop && sig == SIGSTOP) {
            t->awaiting_initial_stop = 0;
            sig = 0;
        }
        resume(tid, sig);
    }
    return 0;
}

int collector_read_string(collector_t* c, pid_t tid, unsigned long long addr, char* buf, size_t size) {
    (void)c;
    if (!buf || size == 0) return -1;
    buf[0] = '\0';

    if (addr == 0) return -1;

    size_t got = 0;
    while (got < size - 1) {
        size_t want = size - 1 - got;
        if (want > 64) want = 64;
        size_t to_page_end = 4096 - ((addr + got) % 4096);
        if (want > to_page_end) want = to_page_end;

        struct iovec local  = { buf + got, want };
        struct iovec remote = { (void *)(uintptr_t)(addr + got), want };

        ssize_t n = process_vm_readv(tid, &local, 1, &remote, 1, 0);
        if (n <= 0) {
            if (got == 0) return -1;
            break;
        }

        for (ssize_t i = 0; i < n; i++) {
            if (buf[got + i] == '\0') return (int)(got + i);
        }
        got += (size_t)n;
    }
    buf[got] = '\0';
    return (int)got;
}

void collector_destroy(collector_t* c) {
    if (!c) return;
    for (int i = 0; i < c->nthreads; i++) {
        int status;
        kill(c->threads[i].tid, SIGKILL);
        waitpid(c->threads[i].tid, &status, __WALL);
    }
    free(c);
}