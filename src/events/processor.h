#ifndef OBSERVARE_PROCESSOR_H
#define OBSERVARE_PROCESSOR_H

#include "collector/collector.h"
#include "event.h"

typedef struct processor processor_t;

processor_t* processor_create(collector_t* c);
void processor_destroy(processor_t* p);

// feed one raw event 
// Returns 1 if *out now holds a finished event else 0
int processor_feed(processor_t* p, const raw_event_t* raw, event_t* out);

#endif