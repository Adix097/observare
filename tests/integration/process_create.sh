. "$(dirname "$0")/lib.sh"
OUT=$("$OBS" --verbose -- "$PROGS/spawn_child" 2>&1)
assert_contains "created"

# the tree must show /bin/true indented under spawn_child
echo "$OUT" | grep -Eq '^ +[0-9]+  /bin/true' || fail "child not shown under parent"
