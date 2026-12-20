. "$(dirname "$0")/lib.sh"
OUT=$("$OBS" --events -- "$PROGS/failed_open" 2>&1)
P=/nonexistent_observare_dir/missing.txt
assert_event    "$P" "FILE_OPEN FAILURE (No such file or directory)"
assert_no_event "$P" "SUCCESS"