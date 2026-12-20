# Architecture

Observare is a pipeline. Each stage knows only about the stage before it.

```text
target program
     |  syscalls
     v
collector (ptrace)      raw_event_t: entry / exit / process created / exited
     |
     v
processor               pairs entry+exit into one event_t, reads paths
     |
     v
tracker (process tree)  who is whose parent, which exe each process runs
     |
     v
detection engine        built-in rules (DR-01..DR-04) + Lua rules
     |
     v
alert printer           timestamped, explainable terminal alerts
```

## Modules

| Module | Path | Responsibility |
|---|---|---|
| Collector | `src/collector/` | Launch and trace the target; follow fork/vfork/clone; read target memory. No detection logic. |
| Syscall decoder | `src/syscall/` | Number-to-name table (generated per architecture) and return-value classification. |
| Event processor | `src/events/` | Combine entry and exit into one normalized event; keep per-thread pending state. |
| Process tracker | `src/process/` | Process records, parent links, executable inheritance and update, dead-record retention. |
| Detection | `src/detection/` | Built-in rules and alert formatting. |
| Lua engine | `src/lua/` | Sandboxed user rules. |
| CLI | `src/cli/` | Option parsing with `getopt_long`. |

## Event lifecycle

1. The collector resumes one thread and waits for the next stop (`waitpid(-1, __WALL)`).
2. At a syscall **entry** the thread is frozen, so the processor reads any path argument from its memory.
3. At the matching **exit** the processor builds one `event_t` with a result of `SUCCESS` or `FAILURE` (kernel errors are `-4095..-1`).
4. `main` updates the tracker (an exec changes a process's executable only if it succeeded).
5. Rules run against the event and the tracker. Matches become alerts.

## Collector interface

`collector.h` is polling-style: `collector_start`, `collector_next`, `collector_read_string`, `collector_destroy`. The collector type is opaque, so an eBPF collector can replace ptrace by producing the same `raw_event_t`.

Design rules:

- **Lazy resume:** a thread stays frozen until the next `collector_next` call, so its memory can be read safely.
- **Per-thread state:** entry/exit alternation is tracked per thread. A fixed table of 256 threads; when full, an error is reported.
- **Ptrace event stops are never forwarded** to the target as signals.
- `PTRACE_O_EXITKILL` kills targets if Observare dies.

## Event representation

`event_t` carries a sequence number, monotonic timestamp, tid, type, syscall, a three-state result (`UNKNOWN`, `SUCCESS`, `FAILURE`), errno, openat flags, and an optional target path (`has_target` says whether it is known).
