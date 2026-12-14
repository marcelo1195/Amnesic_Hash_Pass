#!/usr/bin/env bash
# End-to-end CLI checks. Every expected value is computed here by hand with
# coreutils (sha256sum / sha512sum, printf), which is also the reference for
# reproducing the tool without the binary. Usage: tests/cli_tests.sh ./amnesic_hasher
set -u
BIN=${1:-./amnesic_hasher}
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then echo "[PASS] $1"; pass=$((pass+1)); else echo "[FAIL] $1"; echo "   expected: $3"; echo "   got:      $2"; fail=$((fail+1)); fi; }

# hex string -> raw bytes on stdout
hex2bin() { printf "$(printf '%s' "$1" | sed 's/../\\x&/g')"; }
# sha<N>sum of stdin, hex only
H() { "${ALGO}sum" | cut -d' ' -f1; }

# --- simple mode -------------------------------------------------------------
ALGO=sha512
check "simple sha512 == sha512sum" "$(printf 'secret' | "$BIN")" "$(printf 'secret' | H)"

# --- explode by hand: T = salt||input; rounds x T = H(T); block_i = H(T||i) ---
explode_by_hand() { # algo salt input rounds length
    ALGO=$1; local salt=$2 input=$3 rounds=$4 length=$5 t i out="" blk
    t=$(printf '%s%s' "$salt" "$input" | od -An -v -tx1 | tr -d ' \n')
    for ((i = 0; i < rounds; i++)); do t=$(hex2bin "$t" | H); done
    i=0
    while [ ${#out} -lt $((length * 2)) ]; do
        if [ $i -eq 0 ]; then blk=$(hex2bin "$t" | H); else blk=$({ hex2bin "$t"; printf '%d' $i; } | H); fi
        out="$out$blk"; i=$((i + 1))
    done
    printf '%s' "${out:0:$((length * 2))}"
}
for algo in sha256 sha512; do
    exp=$(explode_by_hand $algo "" "secret" 5 100)
    check "explode $algo rounds=5 length=100 reproduces by hand" \
        "$(printf 'secret' | "$BIN" --explode --algo $algo --rounds 5 --length 100)" "$exp"
    exp=$(explode_by_hand $algo "vol-A" "secret" 3 20)
    check "explode $algo salt rounds=3 length=20 reproduces by hand" \
        "$(printf 'secret' | "$BIN" --explode --algo $algo --salt vol-A --rounds 3 --length 20)" "$exp"
done

# --- argument validation -----------------------------------------------------
for args in "--length 0" "--length 5000" "--length 1x" "--salt x" "--rounds 3" "--explode --rounds -1"; do
    printf 'secret' | "$BIN" $args >/dev/null 2>&1
    rc=$?
    check "rejects: $args" "$([ $rc -ne 0 ] && echo rejected || echo accepted)" "rejected"
done

echo
echo "CLI Summary: $pass Passed, $fail Failed"
[ $fail -eq 0 ]
