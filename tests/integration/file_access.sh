. "$(dirname "$0")/lib.sh"
F=$(mktemp)
echo hello > "$F"
OUT=$("$OBS" --events -- "$PROGS/file_access" "$F" 2>&1)
rm -f "$F"
assert_event "$F" "FILE_OPEN SUCCESS"