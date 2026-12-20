#define _POSIX_C_SOURCE 200809L
#include "detection.h"

#include <time.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>

const char* severity_str(severity_t s) {
    switch (s) {
        case SEV_LOW:    return "LOW";
        case SEV_MEDIUM: return "MEDIUM";
        default:         return "HIGH";
    }
}

static const char* basename_of(const char* path) {
    const char* s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static int is_shell(const char* path) {
    static const char* const shells[] = {"sh", "bash", "dash", "zsh", "ksh", "fish", "ash"};
    const char* b = basename_of(path);
    for (size_t i = 0; i < sizeof shells / sizeof shells[0]; i++) {
        if (strcmp(b, shells[i]) == 0) return 1;
    }
    return 0;
}

static int in_standard_dir(const char* path) {
    static const char* const dirs[] = {"/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/"};
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        if (strncmp(path, dirs[i], strlen(dirs[i])) == 0) return 1;
    }
    return 0;
}

// DR-01: unexpected shell execution only SUCCESSFUL execs count
static int rule_shell_exec(const event_t* e, const tracker_t* tr, alert_t* out) {
    if (e->type != EVENT_PROCESS_EXEC || e->result != RESULT_SUCCESS || !e->has_target) return 0;
    if (!is_shell(e->target)) return 0;

    memset(out, 0, sizeof(*out));
    out->rule_id = "DR-01";
    out->rule_name = "Unexpected Shell Execution";
    out->severity = in_standard_dir(e->target) ? SEV_MEDIUM : SEV_HIGH;
    out->tid = e->tid;
    snprintf(out->exe, sizeof out->exe, "%s", e->target);

    const proc_info_t* p = tracker_find(tr, e->tid);
    if (p && p->parent_tid == 0) return 0; // the operator launched this program directly

    if (p) {
        out->parent_tid = p->parent_tid;
        const proc_info_t* pp = tracker_find(tr, p->parent_tid);
        if (pp && pp->has_exe) {
            snprintf(out->parent_exe, sizeof out->parent_exe, "%s", pp->exe);
        }
    }

    snprintf(
        out->reason, sizeof(out->reason),
        "A monitored process executed a shell%s.",
        out->severity == SEV_HIGH ? " from a non-standard location" : ""
    );
    return 1;
}

static int is_sensitive_path(const char* path) {
    static const char* const exact[] = {
        "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config"};
    for (size_t i = 0; i < sizeof exact / sizeof exact[0]; i++)
        if (strcmp(path, exact[i]) == 0) return 1;
    return strncmp(path, "/etc/sudoers.d/", 15) == 0;
}

static int has_write_intent(unsigned long long flags) {
    return (flags & O_ACCMODE) != O_RDONLY || (flags & O_CREAT) || (flags & O_TRUNC);
}

// DR-02: sensitive file opened for writing
static int rule_sensitive_write(const event_t* e, const tracker_t* tr, alert_t* out) {
    if (e->type != EVENT_FILE_OPEN || !e->has_target) return 0;
    if (!is_sensitive_path(e->target) || !has_write_intent(e->arg_flags)) return 0;

    memset(out, 0, sizeof *out);
    out->rule_id = "DR-02";
    out->rule_name = "Sensitive File Modification";
    out->tid = e->tid;
    snprintf(out->exe, sizeof out->exe, "%s", e->target);

    const proc_info_t* p = tracker_find(tr, e->tid);
    if (p) {
        out->parent_tid = p->parent_tid;
        const proc_info_t* pp = tracker_find(tr, p->parent_tid);

        if (pp && pp->has_exe) {
            snprintf(out->parent_exe, sizeof out->parent_exe, "%s", pp->exe);
        }

        if (p->has_exe) {
            snprintf(out->exe, sizeof out->exe, "%s", p->exe);
        }
    }

    if (e->result == RESULT_SUCCESS) {
        out->severity = SEV_HIGH;
        snprintf(
            out->reason, sizeof out->reason,
            "Opened %.195s for writing (open succeeded; no write observed yet).", e->target
        );
                 
    } else {
        out->severity = SEV_MEDIUM;
        snprintf(
            out->reason, sizeof out->reason,
            "Attempted to open %.150s for writing, but it failed (%s).",
            e->target, strerror(e->err)
        );
    }
    return 1;
}

// DR-03: non-shell program -> shell -> another program.
static int rule_process_chain(const event_t* e, const tracker_t* tr, alert_t* out) {
    if (e->type != EVENT_PROCESS_EXEC || e->result != RESULT_SUCCESS || !e->has_target) return 0;
    if (is_shell(e->target)) return 0;

    const proc_info_t* parent = tracker_parent(tr, e->tid);
    if (!parent || !parent->has_exe || !is_shell(parent->exe)) return 0;
    const proc_info_t* grand = tracker_parent(tr, parent->tid);
    if (!grand || !grand->has_exe || is_shell(grand->exe)) return 0;

    memset(out, 0, sizeof *out);
    out->rule_id = "DR-03";
    out->rule_name = "Suspicious Process Chain";
    out->severity = SEV_MEDIUM;
    out->tid = e->tid;
    out->parent_tid = parent->tid;
    snprintf(out->exe, sizeof out->exe, "%s", e->target);
    snprintf(out->parent_exe, sizeof out->parent_exe, "%s", parent->exe);
    snprintf(out->reason, sizeof out->reason, "Chain: %.80s -> %.40s -> %.80s", grand->exe, parent->exe, e->target);
    return 1;
}

// DR-04: attempt to change credentials
static int rule_privilege(const event_t* e, const tracker_t* tr, alert_t* out) {
    if (e->type != EVENT_PRIVILEGE_CHANGE) return 0;

    memset(out, 0, sizeof *out);
    out->rule_id = "DR-04";
    out->rule_name = "Privilege Modification";
    out->tid = e->tid;

    const proc_info_t* p = tracker_find(tr, e->tid);
    if (p) {
        if (p->has_exe) snprintf(out->exe, sizeof out->exe, "%s", p->exe);
        out->parent_tid = p->parent_tid;
        const proc_info_t* pp = tracker_find(tr, p->parent_tid);
        if (pp && pp->has_exe) {
            snprintf(out->parent_exe, sizeof out->parent_exe, "%s", pp->exe);
        }
    }

    if (e->result == RESULT_SUCCESS) {
        out->severity = (e->arg_flags == 0) ? SEV_HIGH : SEV_MEDIUM;
        snprintf(
            out->reason, sizeof out->reason,
            "setuid(%llu) succeeded: the process changed its user id.",
            e->arg_flags
        );
    } else {
        out->severity = SEV_MEDIUM;
        snprintf(
            out->reason, sizeof out->reason,
            "Attempted setuid(%llu) but it failed (%s); no change was made.",
            e->arg_flags, strerror(e->err)
        );
    }
    return 1;
}

int detection_evaluate(const event_t* e, const tracker_t* tr, alert_t* out) {
    if (rule_shell_exec(e, tr, out)) return 1;
    if (rule_sensitive_write(e, tr, out)) return 1;
    if (rule_process_chain(e, tr, out)) return 1;
    if (rule_privilege(e, tr, out)) return 1;
    return 0;
}

void alert_print(const alert_t* a, int color) {
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tmv);

    const char* on = "";
    const char* off = "";
    if (color) {
        off = "\033[0m";
        if (a->severity == SEV_HIGH) on = "\033[1;31m";
        else if (a->severity == SEV_MEDIUM) on = "\033[1;33m";
        else on = "\033[1;36m";
    }
    printf(
        "\n%s[ALERT] %s%s\n"
        "  Rule:      %s (%s)\n"
        "  Process:   PID %d  %s\n"
        "  Parent:    PID %d  %s\n"
        "  Reason:    %s\n"
        "  Timestamp: %s\n\n",
        on, severity_str(a->severity), off, a->rule_name, a->rule_id,
        a->tid, a->exe[0] ? a->exe : "<unknown>",
        a->parent_tid, a->parent_exe[0] ? a->parent_exe : "<unknown>",
        a->reason, ts
    );
}