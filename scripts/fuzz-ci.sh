#!/usr/bin/env bash
# The fuzz run of docs/SECURITY-SCANNING.md ("Fuzzing"): every Fuzz*
# target in the module, found afresh each run (a file with `func Fuzz`,
# then `go test -list`), each fuzzed for an equal share of FUZZ_BUDGET
# seconds, held between FUZZ_MIN and FUZZ_MAX. The weekly workflow
# (.github/workflows/fuzz.yml) runs it; it runs the same on a
# workstation. A target that fails leaves its input under its package's
# testdata/fuzz/<target>/; each new one is copied to FUZZ_OUT, keeping
# its path, and the run fails when any target did. Commit a crasher
# where Go wrote it, once fixed: it then runs with `go test` as a
# regression seed (CONTRIBUTING.md).
set -uo pipefail

BUDGET=${FUZZ_BUDGET:-1200}
MIN=${FUZZ_MIN:-20}
MAX=${FUZZ_MAX:-60}
OUT=${FUZZ_OUT:-fuzz-out}
ONLY=${FUZZ_ONLY:-} # a regular expression of target names, to run fewer

mkdir -p "$OUT"
marker=$(mktemp)
trap 'rm -f "$marker"' EXIT

# Each package directory with a fuzz target, then the targets `go test`
# lists there (which skips a build-tagged or commented-out one).
targets=()
while IFS= read -r dir; do
  pkg=$(go list "./$dir") || exit 2
  while IFS= read -r name; do
    if [ -n "$ONLY" ] && ! [[ $name =~ $ONLY ]]; then continue; fi
    targets+=("$pkg $name")
  done < <(go test -list '^Fuzz' "$pkg" | grep '^Fuzz')
done < <(grep -rlE --include='*_test.go' '^func Fuzz[A-Z0-9_]' . | xargs -r -n1 dirname | sed 's|^\./||' | sort -u)

n=${#targets[@]}
if [ "$n" -eq 0 ]; then
  echo "no fuzz targets found" >&2
  exit 2
fi
per=$((BUDGET / n))
[ "$per" -lt "$MIN" ] && per=$MIN
[ "$per" -gt "$MAX" ] && per=$MAX
echo "$n fuzz targets, ${per}s each"

failed=()
for t in "${targets[@]}"; do
  pkg=${t% *}
  name=${t#* }
  echo "::group::$name ($pkg)"
  if ! go test -run '^$' -fuzz "^${name}\$" -fuzztime "${per}s" "$pkg"; then
    failed+=("$name ($pkg)")
  fi
  echo "::endgroup::"
done

# The inputs Go wrote while this ran.
while IFS= read -r f; do
  mkdir -p "$OUT/$(dirname "$f")"
  cp "$f" "$OUT/$f"
done < <(find . -path ./"$OUT" -prune -o -path '*/testdata/fuzz/*' -type f -newer "$marker" -print | sed 's|^\./||')

{
  echo "### Fuzzing: $n targets, ${per}s each"
  if [ ${#failed[@]} -eq 0 ]; then
    echo "No target failed."
  else
    echo "Failed:"
    for f in "${failed[@]}"; do echo "- $f"; done
    echo "The inputs are in the run's artifact, at the paths to commit them under once fixed."
  fi
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

[ ${#failed[@]} -eq 0 ]
