. "$(dirname "$0")/lib.sh"
FIX="$(dirname "$0")/../fixtures"

# a valid rule fires on a match and stays quiet otherwise
OUT=$("$OBS" --rules "$FIX/valid.lua" -- /bin/sh -c 'ls /' 2>&1)
assert_contains "T-LS"
OUT=$("$OBS" --rules "$FIX/valid.lua" -- /bin/true 2>&1)
assert_not_contains "T-LS"

# a malformed rule is reported and monitoring still completes
OUT=$("$OBS" --rules "$FIX/malformed.lua" -- /bin/true 2>&1); RC=$?
assert_contains "cannot load rule file"
[ "$RC" -eq 0 ] || fail "monitoring did not complete (exit $RC)"

# a runaway rule is cut off, disabled, and does not hang or crash
OUT=$(timeout 20 "$OBS" --rules "$FIX/loop.lua" -- /bin/true 2>&1); RC=$?
assert_contains "instruction limit exceeded"
[ "$RC" -eq 0 ] || fail "runaway rule broke monitoring (exit $RC)"