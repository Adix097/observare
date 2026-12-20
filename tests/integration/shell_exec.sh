. "$(dirname "$0")/lib.sh"
OUT=$("$OBS" -- "$PROGS/spawn_shell" 2>&1)
assert_contains "DR-01"
assert_contains "[ALERT] MEDIUM"

# a shell the operator launches directly must NOT alert
OUT=$("$OBS" -- /bin/sh -c true 2>&1)
assert_not_contains "DR-01"