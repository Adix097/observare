OBS=$1
PROGS=$2

fail() { 
    echo "FAIL: $*" >&2;
    echo "--- output was:" >&2; 
    echo "$OUT" >&2; 
    exit 1; 
}

assert_contains() { 
    echo "$OUT" | grep -qF -- "$1" || fail "expected: $1";
}

assert_not_contains() { 
    echo "$OUT" | grep -qF -- "$1" && fail "unexpected: $1"; 
    return 0; 
}

# an event prints as header, tid, path
event_for_path() { 
    echo "$OUT" | grep -B2 -F -- "path: $1"; 
}
assert_event() { 
    event_for_path "$1" | grep -qF -- "$2" || fail "path $1: expected $2"; 
}
assert_no_event() { 
    event_for_path "$1" | grep -qF -- "$2" && fail "path $1: unexpected $2";
    return 0;
}
