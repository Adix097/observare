// harmless: as a normal user setuid(0) fails with EPERM and changes nothing
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    if (setuid(0) == 0) { 
        puts("setuid(0) succeeded"); 
        return 0; 
    }
    
    perror("setuid");
    return 0;
}