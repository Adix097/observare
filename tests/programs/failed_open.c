// tries to open a file that does not exist
// must fail with ENOENT
#include <fcntl.h>
#include <stdio.h>

int main(void) {
    int fd = open("/nonexistent_observare_dir/missing.txt", O_RDONLY);
    if (fd >= 0) return 1; // would be surprising
    perror("open");
    return 0;
}