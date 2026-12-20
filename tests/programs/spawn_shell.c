// forks a child that runs /bin/sh -c true so the shell is NOT the root
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t pid = fork();

    if (pid < 0) { 
        perror("fork"); 
        return 1; 
    }
    
    if (pid == 0) {
        execl("/bin/sh", "sh", "-c", "true", (char*)NULL);
        _exit(127);
    }

    int status;
    waitpid(pid, &status, 0);
    return 0;
}