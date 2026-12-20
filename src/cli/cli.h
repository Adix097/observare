#ifndef OBSERVARE_CLI_H
#define OBSERVARE_CLI_H

typedef struct {
    int show_events;
    int quiet;
    int verbose;
    int color;
    const char* rules_path; // file or directory, may be NULL
    char** target_argv; // points into argv; not owned
} cli_options_t;

// 0 = run, 
// 1 = exit successfully 
// -1 = usage error
int cli_parse(int argc, char** argv, cli_options_t* opt);

#endif