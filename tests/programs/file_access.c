// Opens and reads the file given as argv[1]
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    int fd = open(argv[1], O_RDONLY);

    if (fd < 0) { 
        perror("open"); 
        return 1; 
    }
    
    char buf[64];
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    return n < 0 ? 1 : 0;
}
