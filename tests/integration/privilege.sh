. "$(dirname "$0")/lib.sh"
OUT=$("$OBS" -- "$PROGS/priv_attempt" 2>&1)
assert_contains "DR-04"
assert_contains "failed (Operation not permitted)"
assert_not_contains "succeeded"