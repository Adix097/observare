# Detection rules

Alerts are behavioural indicators, not proof of malicious activity.

## Built-in rules

| ID | Name | Fires when | Severity |
|---|---|---|---|
| DR-01 | Unexpected Shell Execution | A non-root process successfully execs a shell (basename `sh`, `bash`, `dash`, `zsh`, `ksh`, `fish`, `ash`) | MEDIUM; HIGH outside `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin` |
| DR-02 | Sensitive File Modification | A sensitive path is opened with write intent (`O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`) | HIGH if the open succeeded; MEDIUM if it failed |
| DR-03 | Suspicious Process Chain | non-shell program, then a shell, then another program | MEDIUM |
| DR-04 | Privilege Modification | `setuid` is called | HIGH for a successful `setuid(0)`; MEDIUM otherwise |

Sensitive paths: `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, and anything under `/etc/sudoers.d/`.

A shell launched directly by the operator (the root target) does not trigger DR-01.

## Lua rules

Pass `--rules FILE_OR_DIR`. Each file calls the global `rule` function:

```lua
rule {
    id = "MY-1",                        -- optional
    name = "ls executed",               -- required
    description = "A process ran ls.",  -- optional, used as the alert reason
    severity = "low",                   -- required: low, medium or high
    condition = function(event)         -- required: return true to alert
        return event.type == "PROCESS_EXEC"
            and event.result == "SUCCESS"
            and event.target ~= nil
            and event.target:match("/ls$") ~= nil
    end
}
```

### Event fields

Unknown values are `nil`, never an empty string.

| Field | Meaning |
|---|---|
| `type` | `PROCESS_EXEC`, `FILE_OPEN`, `PRIVILEGE_CHANGE`, `SYSCALL_OTHER` |
| `result` | `SUCCESS`, `FAILURE`, `UNKNOWN` |
| `syscall` | Syscall name |
| `pid` | Thread id that made the call |
| `target` | Path argument (exec or open) |
| `executable` | The process's current executable |
| `parent_pid`, `parent_executable` | Parent, if known |
| `errno` | Error number, only on failure |
| `flags` | `openat` flags, only for `FILE_OPEN` |

### Sandbox

- Only `base`, `string`, `table` and `math` are available. No `io`, `os`, `package`, `debug`, `load`, `dofile` or `loadfile`.
- Rule files must be text; precompiled bytecode is refused.
- Each rule call is limited to 200,000 VM instructions; the engine has an 8 MB memory cap.
- A rule that errors or hits a limit is disabled and reported once. A malformed file is reported and monitoring continues.

## Known limitations

- **Path aliasing:** paths are recorded as requested, so `/bin/sh` and `/usr/bin/sh` look different.
- **Renamed shells:** DR-01 matches the basename, so a shell renamed to something else is missed. A script named `sh` is a false positive.
- **Open is not write:** DR-02 fires on a write-open. The actual write needs fd tracking, which is not implemented.
- **Tid reuse:** the tracker looks up the newest record for a tid, so a reused id in a long session can confuse ancestry.
- **Threads:** threads appear as separate nodes in the process tree.
- **Exit 127:** a target that exits with 127 looks like a failed launch.
- **Alert timestamp** is taken when the alert is printed, slightly after the event.
