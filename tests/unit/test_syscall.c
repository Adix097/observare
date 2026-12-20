#include <string.h>

#include "check.h"
#include "syscall/syscall.h"

int main(void) {
    int err = 0;

    CHECK(strcmp(syscall_name(1), "write") == 0);
    CHECK(strcmp(syscall_name(59), "execve") == 0);
    CHECK(strcmp(syscall_name(257), "openat") == 0);
    CHECK(syscall_name(-1) == NULL);
    CHECK(syscall_name(999999) == NULL);

    CHECK(syscall_ret_is_error(-2, &err) == 1 && err == 2);
    CHECK(syscall_ret_is_error(-1, &err) == 1 && err == 1);
    CHECK(syscall_ret_is_error(-4095, &err) == 1 && err == 4095);
    CHECK(syscall_ret_is_error(-4096, NULL) == 0);
    CHECK(syscall_ret_is_error(0, NULL) == 0);
    CHECK(syscall_ret_is_error(6, NULL) == 0);
    CHECK(syscall_ret_is_error(139919180935168LL, NULL) == 0);

    return CHECK_DONE();
}