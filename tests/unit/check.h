#ifndef OBSERVARE_CHECK_H
#define OBSERVARE_CHECK_H

#include <stdio.h>

static int g_failures = 0;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failures++;                                                   \
        }                                                                   \
    } while (0)

#define CHECK_DONE() (g_failures == 0 ? (puts("ok"), 0) : 1)

#endif