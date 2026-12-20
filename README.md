# Observare

A lightweight Linux runtime security monitor. It runs a program under `ptrace`, watches the system calls it makes, tracks the processes it spawns, and raises explainable alerts when behaviour looks suspicious. Detection rules are built in or written in Lua.

Observare looks at **what a program does**, not what it looks like. An alert is a behavioural indicator, not proof of malice.

## Features

- Launches and traces a target program, including its children (fork, vfork, clone).
- Decodes syscall entry and exit and tells success from failure (a failed open is never reported as an open).
- Reads file paths from the target's memory while it is stopped.
- Tracks a process tree with executable paths.
- Four built-in rules and sandboxed Lua custom rules.
- Timestamped alerts with an explanation.

## Requirements

Debian 13 (or similar), x86_64.

```bash
sudo apt install -y build-essential cmake pkg-config liblua5.4-dev git
```

## Build and test

```bash
cmake -S . -B build && cmake --build build
ctest --test-dir build --output-on-failure
```

## Usage

```bash
./build/observare [OPTIONS] -- PROGRAM [ARGUMENTS...]
```

| Option | Meaning |
|---|---|
| `--events` | Show observed events |
| `--quiet` | Show only alerts and errors |
| `--verbose` | Extra diagnostics |
| `--rules PATH` | Load Lua rules from a file or directory |
| `--no-color` | Disable colour |
| `--help`, `--version` | Help and version |

Observare exits with the target's exit status (`128 + signal` if it was killed).

## Demo

Only use programs you own or understand.

```bash
# A shell spawned by a monitored program: DR-01 alert
./build/observare -- ./build/spawn_shell

# A failed privilege attempt: DR-04 alert, no change is made
./build/observare -- ./build/priv_attempt

# A failed open, shown as FAILURE
./build/observare --events -- ./build/failed_open

# A custom Lua rule
./build/observare --rules rules -- sh -c 'ls /'
```

## Built-in rules

See [docs/detection-rules.md](docs/detection-rules.md).

## Generating the syscall table for an architecture

Syscall numbers differ per CPU architecture, so the name table is generated, not hand-written. `tools/gen_syscall_table.sh` reads a kernel header and emits a C array indexed by syscall number.

x86_64 (current):

```bash
tools/gen_syscall_table.sh /usr/include/x86_64-linux-gnu/asm/unistd_64.h > src/syscall/table_x86_64.inc
```

## Performance

Median of 5 runs, `--quiet`, x86_64 Debian 13. Reproduce with `tools/bench.sh ./build/observare 5`.

| Workload | Native ms | Monitored ms | x | +Lua rules ms | x |
|---|---|---|---|---|---|
| syscall-heavy (find) | 22 | 321 | 14.6 | 330 | 15.0 |
| fork/exec-heavy | 24 | 55 | 2.3 | 57 | 2.4 |
| file-open-heavy | 24 | 80 | 3.3 | 83 | 3.5 |
| cpu-bound (few syscalls) | 258 | 262 | 1.0 | 262 | 1.0 |

## Limitations

- x86_64 only. ptrace slows syscall-heavy targets significantly (see Performance).
- Only selected syscalls are decoded (exec, openat, setuid so far).
- Network monitoring, file-descriptor tracking and eBPF are not implemented yet.
- See the known limitations in `docs/detection-rules.md`.

## Future plans

eBPF collector, network monitoring, fd tracking, SQLite storage, more rules.
