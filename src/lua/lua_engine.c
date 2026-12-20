#include "lua_engine.h"

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RULES 64
#define MEM_LIMIT (8u * 1024 * 1024)   // per engine
#define INSN_LIMIT 200000              // VM instructions per rule call

typedef struct {
    size_t used;
    size_t limit;
} mem_t;

typedef struct {
    int ref; // registry reference to the condition function
    int disabled;
    severity_t severity;
    char id[32];
    char name[96];
    char description[200];
} lua_rule_t;

struct lua_engine {
    lua_State* L;
    mem_t mem;
    lua_rule_t rules[MAX_RULES];
    int nrules;
};

// allocator that enforces the memory cap
// when ptr is NULL, osize is a type tag and not a size, so it must be ignored
static void* limited_alloc(void* ud, void* ptr, size_t osize, size_t nsize) {
    mem_t* m = ud;
    if (ptr == NULL) osize = 0;
    if (nsize == 0) {
        free(ptr);
        m->used -= osize;
        return NULL;
    }

    if (m->used - osize + nsize > m->limit) return NULL; // lua raises a memory error
    void* np = realloc(ptr, nsize);
    if (np) m->used = m->used - osize + nsize;
    return np;
}

// fires after INSN_LIMIT instructions and aborts the running rule
static void limit_hook(lua_State* L, lua_Debug* ar) {
    (void)ar;
    luaL_error(L, "instruction limit exceeded");
}

// calls with the instruction limit active
static int guarded_pcall(lua_State* L, int nargs, int nresults) {
    lua_sethook(L, limit_hook, LUA_MASKCOUNT, INSN_LIMIT);
    int rc = lua_pcall(L, nargs, nresults, 0);
    lua_sethook(L, NULL, 0, 0);
    return rc;
}

static const char* errmsg(lua_State* L) {
    const char* m = lua_tostring(L, -1);
    return m ? m : "(non-string error)";
}

// ---- rule registration ----

static const char* str_field(lua_State* L, const char* key, int required) {
    lua_getfield(L, 1, key);
    int t = lua_type(L, -1);
    const char* s = NULL;

    if (t == LUA_TSTRING) {
        s = lua_tostring(L, -1);
    } else if (t != LUA_TNIL || required) {
        lua_pop(L, 1);
        luaL_error(L, "rule field '%s' must be a string", key);
    }
    lua_pop(L, 1); // the table still references the string, so s stays valid
    return s;
}

static int l_rule(lua_State* L) {
    lua_engine_t* e = lua_touserdata(L, lua_upvalueindex(1));
    luaL_checktype(L, 1, LUA_TTABLE);
    if (e->nrules >= MAX_RULES) return luaL_error(L, "too many rules (max %d)", MAX_RULES);

    lua_rule_t* r = &e->rules[e->nrules];
    memset(r, 0, sizeof *r);

    const char* name = str_field(L, "name", 1);
    const char* sev = str_field(L, "severity", 1);
    const char* desc = str_field(L, "description", 0);
    const char* id = str_field(L, "id", 0);

    if (strcmp(sev, "low") == 0) r->severity = SEV_LOW;
    else if (strcmp(sev, "medium") == 0) r->severity = SEV_MEDIUM;
    else if (strcmp(sev, "high") == 0) r->severity = SEV_HIGH;
    else return luaL_error(L, "severity must be low, medium or high");

    snprintf(r->name, sizeof r->name, "%s", name);
    snprintf(r->description, sizeof r->description, "%s", desc ? desc : "");
    if (id) snprintf(r->id, sizeof r->id, "%s", id);
    else snprintf(r->id, sizeof r->id, "LUA-%d", e->nrules + 1);

    lua_getfield(L, 1, "condition");
    if (!lua_isfunction(L, -1)) {
        lua_pop(L, 1);
        return luaL_error(L, "rule field 'condition' must be a function");
    }
    r->ref = luaL_ref(L, LUA_REGISTRYINDEX); // pops the function
    e->nrules++;
    return 0;
}

// ---- sandbox setup ----

static void open_safe_libs(lua_State* L) {
    // Only these libraries: no io, os, package, debug, coroutine
    luaL_requiref(L, "_G", luaopen_base, 1);          lua_pop(L, 1);
    luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1); lua_pop(L, 1);
    luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1);  lua_pop(L, 1);
    luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1);  lua_pop(L, 1);

    static const char* const banned[] = {"dofile", "loadfile", "load", "collectgarbage"};
    for (size_t i = 0; i < sizeof banned / sizeof banned[0]; i++) {
        lua_pushnil(L);
        lua_setglobal(L, banned[i]);
    }
}

lua_engine_t* lua_engine_create(void) {
    lua_engine_t* e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->mem.limit = MEM_LIMIT;
    e->L = lua_newstate(limited_alloc, &e->mem);
    if (!e->L) { free(e); return NULL; }

    open_safe_libs(e->L);
    lua_pushlightuserdata(e->L, e); // upvalue: which engine owns the rule
    lua_pushcclosure(e->L, l_rule, 1);
    lua_setglobal(e->L, "rule");
    return e;
}

void lua_engine_destroy(lua_engine_t* e) {
    if (!e) return;
    lua_close(e->L);
    free(e);
}

int lua_engine_load_file(lua_engine_t* e, const char* path) {
    lua_State* L = e->L;
    int before = e->nrules;

    if (luaL_loadfilex(L, path, "t") != LUA_OK) { // "t": text only, no bytecode
        fprintf(stderr, "observare: cannot load rule file %s: %s\n", path, errmsg(L));
        lua_pop(L, 1);
        return -1;
    }
    if (guarded_pcall(L, 0, 0) != LUA_OK) {
        fprintf(stderr, "observare: error in rule file %s: %s\n", path, errmsg(L));
        lua_pop(L, 1);
        for (int i = before; i < e->nrules; i++) { // roll back partial registration
            luaL_unref(L, LUA_REGISTRYINDEX, e->rules[i].ref);
        }
        e->nrules = before;
        return -1;
    }
    return e->nrules - before;
}

// ---- building the event table (runs under pcall) ----

typedef struct {
    const event_t* ev;
    const tracker_t* tr;
} push_ctx_t;

static void set_str(lua_State* L, const char* key, const char* v) {
    lua_pushstring(L, v);
    lua_setfield(L, -2, key);
}

static void set_int(lua_State* L, const char* key, lua_Integer v) {
    lua_pushinteger(L, v);
    lua_setfield(L, -2, key);
}

static int push_event_c(lua_State* L) {
    const push_ctx_t* c = lua_touserdata(L, 1);
    const event_t* e = c->ev;

    lua_createtable(L, 0, 10);
    set_str(L, "type", event_type_str(e->type));
    set_str(L, "result", result_str(e->result));
    if (e->syscall_name) set_str(L, "syscall", e->syscall_name);
    set_int(L, "pid", e->tid);
    if (e->result == RESULT_FAILURE) set_int(L, "errno", e->err);
    if (e->has_target) set_str(L, "target", e->target);
    if (e->type == EVENT_FILE_OPEN) set_int(L, "flags", (lua_Integer)e->arg_flags);

    const proc_info_t* p = tracker_find(c->tr, e->tid);
    if (p) {
        if (p->has_exe) set_str(L, "executable", p->exe);
        if (p->parent_tid != 0) {
            set_int(L, "parent_pid", p->parent_tid);
            const proc_info_t* pp = tracker_find(c->tr, p->parent_tid);
            if (pp && pp->has_exe) set_str(L, "parent_executable", pp->exe);
        }
    }
    return 1;
}

static void fill_alert(const lua_rule_t* r, const event_t* ev, const tracker_t* tr, alert_t* out) {
    memset(out, 0, sizeof *out);
    out->rule_id = r->id;
    out->rule_name = r->name;
    out->severity = r->severity;
    out->tid = ev->tid;
    const proc_info_t* p = tracker_find(tr, ev->tid);
    if (p) {
        if (p->has_exe) snprintf(out->exe, sizeof out->exe, "%s", p->exe);
        out->parent_tid = p->parent_tid;
        const proc_info_t* pp = tracker_find(tr, p->parent_tid);
        if (pp && pp->has_exe) snprintf(out->parent_exe, sizeof out->parent_exe, "%s", pp->exe);
    }
    snprintf(
        out->reason, sizeof out->reason, "%.200s",
        r->description[0] ? r->description : "Custom rule matched"
    );
}

int lua_engine_evaluate(lua_engine_t* e, const event_t* ev, const tracker_t* tr, alert_t* out) {
    if (e->nrules == 0) return 0;
    lua_State* L = e->L;

    push_ctx_t ctx = {ev, tr};
    lua_pushcfunction(L, push_event_c);
    lua_pushlightuserdata(L, &ctx);
    if (lua_pcall(L, 1, 1, 0) != LUA_OK) {
        fprintf(stderr, "observare: cannot build event for Lua: %s\n", errmsg(L));
        lua_pop(L, 1);
        return 0;
    }
    // Event table is now on top of the stack.

    int matched = 0;
    for (int i = 0; i < e->nrules && !matched; i++) {
        lua_rule_t* r = &e->rules[i];
        if (r->disabled) continue;

        lua_rawgeti(L, LUA_REGISTRYINDEX, r->ref);
        lua_pushvalue(L, -2); // argument: the event
        if (guarded_pcall(L, 1, 1) != LUA_OK) {
            fprintf(stderr, "observare: rule '%s' failed and is disabled: %s\n", r->name, errmsg(L));
            r->disabled = 1;
            lua_pop(L, 1);
            continue;
        }
        if (lua_toboolean(L, -1)) {
            fill_alert(r, ev, tr, out);
            matched = 1;
        }
        lua_pop(L, 1);
    }
    lua_pop(L, 1); // the event table
    return matched;
}