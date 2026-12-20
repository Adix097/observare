#include "event.h"

const char* event_type_str(event_type_t t) {
    switch (t) {
        case EVENT_FILE_OPEN:        return "FILE_OPEN";
        case EVENT_PROCESS_EXEC:     return "PROCESS_EXEC";
        case EVENT_PRIVILEGE_CHANGE: return "PRIVILEGE_CHANGE";
        default:                     return "SYSCALL_OTHER";
    }
}

const char* result_str(result_t r) {
    switch (r) {
        case RESULT_SUCCESS: return "SUCCESS";
        case RESULT_FAILURE: return "FAILURE";
        default:             return "UNKNOWN";
    }
}