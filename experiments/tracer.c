#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s program [args...]\n", argv[0]);
        return 2;
    }

    pid_t pid = fork();
    if (pid < 0) { 
        perror("fork"); 
        return 1; 
    }

    if (pid == 0) { 
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP); // pause so parents can set options
        execvp(argv[1], &argv[1]);
        perror("execvp");
        _exit(127);
    }

    int status;
    waitpid(pid, &status, 0); // SIGSTOP
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC);

    int in_syscall = 0;
    int sig = 0; // signal to pass back to child
    for (;;) {
        ptrace(PTRACE_SYSCALL, pid, 0, sig);
        sig = 0;
        if (waitpid(pid, &status, 0) < 0) { 
            perror("waitpid"); 
            break; 
        }

        if (WIFEXITED(status)) {
            printf("target exited with %d\n", WEXITSTATUS(status));
            break;
        }

        if (WIFSIGNALED(status)) {
            printf("target killed by signal %d\n", WTERMSIG(status));
            break;
        }

        if (!WIFSTOPPED(status)) continue;

        if (WSTOPSIG(status) == (SIGTRAP | 0x80)) { // syscall stop
            struct user_regs_struct regs;
            ptrace(PTRACE_GETREGS, pid, 0, &regs);
            if (!in_syscall) {
                printf("ENTRY nr=%llu\n", regs.orig_rax);
                in_syscall = 1;
            } else {
                printf("EXIT  nr=%llu ret=%lld\n", regs.orig_rax, (long long)regs.rax);
                in_syscall = 0;
            }
        } else {
            if ((status >> 16) == 0) sig = WSTOPSIG(status); // real signals only
        }
    }
    return 0;
}