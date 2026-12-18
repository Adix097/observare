#include "syscall.h"
#include <stddef.h>
#include "table_x86_64.inc" // arch-specific data lives only here

const char *syscall_name(long nr) {
    if (
        nr < 0 || 
        (size_t)nr >= sizeof syscall_names / sizeof syscall_names[0]
    ) return NULL;
    return syscall_names[nr];
}

int syscall_ret_is_error(long long ret, int *err_out) {
    if (ret >= -4095LL && ret <= -1LL) {
        if (err_out) *err_out = (int)-ret;
        return 1;
    }
    return 0;
}
