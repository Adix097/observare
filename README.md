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

## Limitations

- x86_64 only. ptrace slows the target (about 15x on a syscall-heavy workload).
- Only selected syscalls are decoded (exec, openat, setuid so far).
- Network monitoring, file-descriptor tracking and eBPF are not implemented yet.
- See the known limitations in `docs/detection-rules.md`.

## Future plans

eBPF collector, network monitoring, fd tracking, SQLite storage, more rules.
