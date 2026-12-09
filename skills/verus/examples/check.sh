#!/usr/bin/env bash
# Acceptance check for ack_codec.rs.
#
#  1. The file verifies under --no-cheating with a stated bound.
#  2. Each mutant (a seeded bug) is rejected.  A mutant that still verifies
#     means the specification does not constrain that behavior.
#
# Exit 0 only if both hold.
set -u
cd "$(dirname "$0")"
SRC=ack_codec.rs
VERUS=(timeout 300 verus --no-cheating --rlimit 30)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
status=0

verus --version 2>&1 | grep -m1 Version

out=$("${VERUS[@]}" "$SRC" 2>&1); rc=$?
echo "$out" | grep -E 'verification results'
if [ $rc -ne 0 ] || ! echo "$out" | grep -qE '[1-9][0-9]* verified, 0 errors'; then
  echo "FAIL: $SRC does not verify"; echo "$out" | tail -20; status=1
fi

# name | sed expression applied to the source
mutants=(
  "accepts trailing bytes|s/if n > 4 { return Err(DecodeError::BadLength); }//"
  "wrong error for short ACK|s/if n < 4 { return Err(DecodeError::ShortHeader); }/if n < 4 { return Err(DecodeError::BadLength); }/"
  "little-endian block|s/Ok(be16(d, 2))/Ok(((d[3] as u16) << 8) | (d[2] as u16))/"
  "wrong opcode on encode|s/push_be16(\&mut out, ACK);/push_be16(\&mut out, 3);/"
)
for m in "${mutants[@]}"; do
  name=${m%%|*}; expr=${m#*|}
  sed "$expr" "$SRC" > "$tmp/m.rs"
  if cmp -s "$SRC" "$tmp/m.rs"; then
    echo "BROKEN MUTANT (sed changed nothing): $name"; status=1; continue
  fi
  if "${VERUS[@]}" "$tmp/m.rs" >/dev/null 2>&1; then
    echo "SURVIVED: $name  (the spec does not rule this bug out)"; status=1
  else
    echo "killed:   $name"
  fi
done

exit $status
