#!/usr/bin/env bash
# run-legs.sh LEGS_FILE TREE OUT ID...
# The same legs and the same verdicts as the 5820's mutate scripts, for one group of legs
# on one runner. Each leg removes exactly one rule, rebuilds, and runs the one Sweettest
# case aimed at it: the case must FAIL, with a panic. Then the code is restored.
#   PROVEN       the case failed with a panic
#   NOT PROVEN   the case still passed without the rule
#   UNCLEAR      it failed in the test's own plumbing, or without a panic
#   ANCHOR NOT FOUND / BUILD FAILED   the leg did not run
# Runs inside `nix develop` (the workflow starts it there). Writes OUT/summary.txt and
# one log per leg.
set -uo pipefail
LEGS_FILE=$(realpath "$1"); TREE=$(realpath "$2"); OUT=$(mkdir -p "$3" && realpath "$3"); shift 3
SUMMARY=$OUT/summary.txt; : > "$SUMMARY"
# Only the Sweettest build uses target/native-tests (as on the 5820 and in workbench.yml):
# the zome build must write to target/wasm32-unknown-unknown, where the hApp is packed from.
NATIVE=$TREE/target/native-tests
echo "open-files limit: $(ulimit -n)"

leg_field() { python3 -I - "$LEGS_FILE" "$1" "$2" <<'PY'
import sys, importlib.util
s = importlib.util.spec_from_file_location("legs", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
leg = next(l for l in m.LEGS if l[0] == sys.argv[2]); print(leg[int(sys.argv[3])])
PY
}

for id in "$@"; do
  target=$(leg_field "$id" 4); case=$(leg_field "$id" 5); rule=$(leg_field "$id" 6)
  echo "::group::$id ($target::$case)"; start=$(date +%s)
  git -C "$TREE" checkout -q -- .
  if ! python3 -I - "$LEGS_FILE" "$id" "$TREE" <<'PY'
import sys, os, importlib.util
s = importlib.util.spec_from_file_location("legs", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
leg = next(l for l in m.LEGS if l[0] == sys.argv[2]); p = os.path.join(sys.argv[3], leg[1])
t = open(p).read()
if t.count(leg[2]) != 1: sys.exit(f"anchor matches {t.count(leg[2])} times")
open(p, "w").write(t.replace(leg[2], leg[3]))
PY
  then echo "$id: ANCHOR NOT FOUND (not run)" | tee -a "$SUMMARY"; echo "::endgroup::"; continue; fi
  if ! (cd "$TREE" && bun run build:happ) > "$OUT/$id-build.log" 2>&1 < /dev/null; then
    echo "$id: BUILD FAILED with the rule removed, see $id-build.log" | tee -a "$SUMMARY"
    tail -20 "$OUT/$id-build.log"; git -C "$TREE" checkout -q -- .; echo "::endgroup::"; continue
  fi
  (cd "$TREE" && CARGO_TARGET_DIR="$NATIVE" cargo test -p requests_and_offers_sweettest --test "$target" -- --exact "$case" --test-threads=1) > "$OUT/$id.log" 2>&1 < /dev/null; status=$?
  git -C "$TREE" checkout -q -- .
  if [ $status -ne 0 ] && grep -qE "ZomeNotFound|Failed to read the forge zome|FunctionMissing" "$OUT/$id.log"; then
    echo "$id: UNCLEAR ($rule): $target::$case failed in the test's own plumbing, not at the rule" | tee -a "$SUMMARY"
    grep -m1 -E "ZomeNotFound|Failed to read the forge zome|FunctionMissing" "$OUT/$id.log" | cut -c1-320 | sed 's/^/      /' | tee -a "$SUMMARY"
  elif [ $status -ne 0 ] && grep -q "panicked at" "$OUT/$id.log"; then
    echo "$id: PROVEN ($rule): $target::$case fails without it" | tee -a "$SUMMARY"
    grep -m1 "panicked at" -A1 "$OUT/$id.log" | tr '\n' ' ' | cut -c1-320 | sed 's/^/      /' | tee -a "$SUMMARY"; echo >> "$SUMMARY"
  elif [ $status -eq 0 ]; then
    echo "$id: NOT PROVEN ($rule): $target::$case still passes without it" | tee -a "$SUMMARY"
  else
    echo "$id: UNCLEAR ($rule): failed without a panic, see $id.log" | tee -a "$SUMMARY"
    tail -20 "$OUT/$id.log"
  fi
  echo "::endgroup::"; echo "$id done in $(( $(date +%s) - start ))s"
done
git -C "$TREE" checkout -q -- .
# The group fails unless every one of its legs is PROVEN, so a failing group shows in the matrix.
[ "$(grep -c ': PROVEN' "$SUMMARY")" = "$#" ] || { echo "not every leg in this group is PROVEN"; exit 1; }
