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

struct collector {
    pid_t pid;
    int in_syscall; // next syscall stop is an EXIT if set
    int resume_sig; // real signal to hand back to the target
    int finished;
};

// x86_64-specific
static int read_syscall_regs(pid_t pid, raw_event_t *ev, int is_exit) {
    struct user_regs_struct r;
    if (ptrace(PTRACE_GETREGS, pid, 0, &r) < 0) return -1;

    ev->nr = (long)r.orig_rax;
    if (is_exit) {
        ev->ret = (long long)r.rax;
    } else {
        ev->args[0] = r.rdi; ev->args[1] = r.rsi; ev->args[2] = r.rdx;
        ev->args[3] = r.r10; ev->args[4] = r.r8;  ev->args[5] = r.r9;
    }
    return 0;
}

collector_t *collector_start(char *const argv[]) {
    collector_t *c = calloc(1, sizeof *c);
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
    if (ptrace(
            PTRACE_SETOPTIONS, pid, 0,
            PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC
        ) < 0
    ) {
        perror("PTRACE_SETOPTIONS");
        kill(pid, SIGKILL); 
        waitpid(pid, &status, 0);
        free(c); 
        return NULL;
    }
    c->pid = pid;
    return c;
}

int collector_next(collector_t *c, raw_event_t *ev) {
    if (c->finished) return 0;
    memset(ev, 0, sizeof *ev);
    ev->tid = c->pid;

    for (;;) {
        if (ptrace(PTRACE_SYSCALL, c->pid, 0, c->resume_sig) < 0) {
            perror("PTRACE_SYSCALL");
            return -1;
        }
        c->resume_sig = 0;

        int status;
        while (waitpid(c->pid, &status, 0) < 0) {
            if (errno != EINTR) { 
                perror("waitpid"); 
                return -1; 
            }
        }

        if (WIFEXITED(status)) {
            c->finished = 1;
            ev->kind = RAW_TARGET_EXITED;
            ev->exit_code = WEXITSTATUS(status);
            return 1;
        }

        if (WIFSIGNALED(status)) {
            c->finished = 1;
            ev->kind = RAW_TARGET_SIGNALED;
            ev->signal = WTERMSIG(status);
            return 1;
        }

        if (!WIFSTOPPED(status)) continue;
        if ((status >> 16) != 0) continue; // not ours to report or forward

        if (WSTOPSIG(status) == (SIGTRAP | 0x80)) { // syscall stop
            int is_exit = c->in_syscall;
            if (read_syscall_regs(c->pid, ev, is_exit) < 0) {
                perror("PTRACE_GETREGS");
                return -1;
            }
            ev->kind = is_exit ? RAW_SYSCALL_EXIT : RAW_SYSCALL_ENTRY;
            c->in_syscall = !is_exit;
            return 1;
        }

        c->resume_sig = WSTOPSIG(status); // genuine signal: pass it on
    }
}

void collector_destroy(collector_t *c) {
    if (!c) return;
    if (!c->finished) {
        int status;
        kill(c->pid, SIGKILL);
        waitpid(c->pid, &status, 0);
    }
    free(c);
}

int collector_read_string(collector_t *c, unsigned long long addr, char *buf, size_t size) {
    if (!c || !buf || size == 0) return -1;
    buf[0] = '\0';

    if (addr == 0) return -1;

    size_t got = 0;
    while (got < size - 1) {
        size_t want = size - 1 - got;
        if (want > 64) want = 64; // dont cross a page boundary in one read; the next page may be unmapped
        size_t to_page_end = 4096 - ((addr + got) % 4096);
        if (want > to_page_end) want = to_page_end;

        struct iovec local = { buf + got, want };
        struct iovec remote = { (void *)(uintptr_t)(addr + got), want };
        ssize_t n = process_vm_readv(c->pid, &local, 1, &remote, 1, 0);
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
