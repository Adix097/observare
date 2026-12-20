#!/bin/sh
# Usage: tools/bench.sh OBSERVARE_BINARY [RUNS] [RULES_DIR]
# Prints median wall time (ms) native vs monitored vs monitored+Lua rules.
set -eu
OBS=${1:?usage: bench.sh OBSERVARE_BINARY [RUNS] [RULES_DIR]}
RUNS=${2:-5}
RULES=${3:-rules}

now() { date +%s%N; }
median() { sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}'; }

# time_ms CMD...: run RUNS times, print the median in ms
time_ms() {
    i=0
    while [ "$i" -lt "$RUNS" ]; do
        s=$(now); "$@" >/dev/null 2>&1 || true; e=$(now)
        echo $(( (e - s) / 1000000 ))
        i=$((i + 1))
    done | median
}

echo "| Workload | Native ms | Monitored ms | x | +Lua rules ms | x |"
echo "|---|---|---|---|---|---|"

while IFS='|' read -r name cmd; do
    [ -z "$name" ] && continue
    n=$(time_ms sh -c "$cmd")
    m=$(time_ms "$OBS" --quiet -- sh -c "$cmd")
    l=$(time_ms "$OBS" --quiet --rules "$RULES" -- sh -c "$cmd")
    awk -v a="$name" -v n="$n" -v m="$m" -v l="$l" 'BEGIN {
        if (n < 1) n = 1;
        printf "| %s | %d | %d | %.1f | %d | %.1f |\n", a, n, m, m/n, l, l/n }'
done <<'WORKLOADS'
syscall-heavy (find)|find /usr/share -maxdepth 2
fork/exec-heavy|i=0; while [ $i -lt 50 ]; do /bin/true; i=$((i+1)); done
file-open-heavy|for f in /etc/*.conf; do cat "$f"; done
cpu-bound (few syscalls)|i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done
WORKLOADS
