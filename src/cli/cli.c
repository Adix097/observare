#include "cli.h"

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define OBSERVARE_VERSION "0.1.0"

static void print_usage(FILE* f) {
    fprintf(f,
        "Usage: observare [OPTIONS] -- PROGRAM [ARGUMENTS...]\n\n"
        "Options:\n"
        "  --events       Show observed events\n"
        "  --quiet        Show only alerts and errors\n"
        "  --verbose      Show extra diagnostic output\n"
        "  --rules PATH   Load Lua rules from a file or a directory\n"
        "  --no-color     Disable colored output\n"
        "  --help         Show this help\n"
        "  --version      Show the version\n"
    );
}

int cli_parse(int argc, char** argv, cli_options_t* opt) {
    opt->show_events = 0;
    opt->quiet = 0;
    opt->verbose = 0;
    opt->rules_path = NULL;
    opt->target_argv = NULL;

    // colors are good
    opt->color = isatty(STDOUT_FILENO) && getenv("NO_COLOR") == NULL;

    static const struct option longopts[] = {
        {"events",   no_argument,       0, 'e'},
        {"quiet",    no_argument,       0, 'q'},
        {"verbose",  no_argument,       0, 'v'},
        {"rules",    required_argument, 0, 'r'},
        {"no-color", no_argument,       0, 'n'},
        {"help",     no_argument,       0, 'h'},
        {"version",  no_argument,       0, 'V'},
        {0, 0, 0, 0}
    };

    int c;
    // the leading '+' stops parsing at the first non-option
    // so the target's own arguments are never touched
    while ((c = getopt_long(argc, argv, "+", longopts, NULL)) != -1) {
        switch (c) {
        case 'e': opt->show_events = 1; break;
        case 'q': opt->quiet = 1; break;
        case 'v': opt->verbose = 1; break;
        case 'r': opt->rules_path = optarg; break;
        case 'n': opt->color = 0; break;
        case 'h': print_usage(stdout); return 1;
        case 'V': printf("observare %s\n", OBSERVARE_VERSION); return 1;
        default:  print_usage(stderr); return -1;
        }
    }

    if (opt->quiet && opt->verbose) {
        fprintf(stderr, "observare: --quiet and --verbose cannot be combined\n");
        return -1;
    }
    if (optind >= argc) {
        fprintf(stderr, "observare: no target program given\n");
        print_usage(stderr);
        return -1;
    }
    opt->target_argv = &argv[optind];
    return 0;
}