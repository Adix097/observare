#ifndef OBSERVARE_SYSCALL_H
#define OBSERVARE_SYSCALL_H

// NULL if the number is unknown
const char *syscall_name(long nr);

/* Raw kernel return -> failure? If so, *err_out gets the errno value. */
int syscall_ret_is_error(long long ret, int *err_out);

#endif