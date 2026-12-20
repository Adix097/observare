#ifndef OBSERVARE_LUA_ENGINE_H
#define OBSERVARE_LUA_ENGINE_H

#include "detection/detection.h"
#include "events/event.h"
#include "process/process.h"

typedef struct lua_engine lua_engine_t;

lua_engine_t* lua_engine_create(void);
void lua_engine_destroy(lua_engine_t* e);

// Load one rule file, returns the number of rules registered, or -1 on error
// on error nothing from that file stays registered
int lua_engine_load_file(lua_engine_t* e, const char* path);

// run all enabled rules on one event, returns 1 if a rule matched and *out is filled 
// strings in *out point into the engine: 
// print the alert before destroying the engine
int lua_engine_evaluate(lua_engine_t* e, const event_t* ev, const tracker_t* tr, alert_t* out);

#endif