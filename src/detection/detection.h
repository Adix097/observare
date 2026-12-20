#ifndef OBSERVARE_DETECTION_H
#define OBSERVARE_DETECTION_H

#include <sys/types.h>

#include "events/event.h"
#include "process/process.h"

typedef enum { SEV_LOW, SEV_MEDIUM, SEV_HIGH } severity_t;

typedef struct {
    const char* rule_id;
    const char* rule_name;
    severity_t severity;
    pid_t tid;
    pid_t parent_tid;
    char exe[PROC_EXE_MAX];
    char parent_exe[PROC_EXE_MAX];
    char reason[256];
} alert_t;

const char* severity_str(severity_t s);

// run all built-in rules on one finished event
// returns 1 if *out is filled
int detection_evaluate(const event_t* e, const tracker_t* tr, alert_t* out);

void alert_print(const alert_t* a, int color);

#endif