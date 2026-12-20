#include <string.h>

#include "check.h"
#include "process/process.h"

int main(void) {
    tracker_t* t = tracker_create();

    tracker_add_root(t, 100, 1);
    CHECK(tracker_find(t, 100) != NULL);
    CHECK(tracker_find(t, 100)->has_exe == 0);
    tracker_on_exec(t, 100, "/usr/bin/app");
    CHECK(strcmp(tracker_find(t, 100)->exe, "/usr/bin/app") == 0);

    tracker_on_create(t, 100, 101, 2);
    CHECK(tracker_find(t, 101)->parent_tid == 100);
    CHECK(strcmp(tracker_find(t, 101)->exe, "/usr/bin/app") == 0);

    tracker_on_exec(t, 101, "/bin/sh");
    CHECK(strcmp(tracker_find(t, 101)->exe, "/bin/sh") == 0);
    CHECK(strcmp(tracker_find(t, 100)->exe, "/usr/bin/app") == 0);
    CHECK(tracker_parent(t, 101) == tracker_find(t, 100));

    tracker_on_exit(t, 101);
    CHECK(tracker_find(t, 101) != NULL && tracker_find(t, 101)->alive == 0);

    tracker_on_create(t, 100, 101, 3);
    CHECK(tracker_find(t, 101)->alive == 1);
    CHECK(tracker_find(t, 101)->start_ns == 3);

    for (int i = 0; i < 2000; i++) {
        tracker_on_create(t, 100, 1000 + i, 10 + (uint64_t)i);
        tracker_on_exit(t, 1000 + i);
    }
    CHECK(tracker_find(t, 100) != NULL);
    CHECK(tracker_find(t, 1000 + 1999) != NULL);

    tracker_destroy(t);
    return CHECK_DONE();
}
