#!/bin/sh
# Copyright 2026 Carbon Hammer LLC
# SPDX-License-Identifier: Apache-2.0
#
# release-check.sh rebuilds a release from its tag in a clean clone, the
# way the release recipe builds it (docs/VERSIONING.md, "Building and
# signing a release"), and compares the SHA-256 of what it built with the
# release's SHA256SUMS. Run it on a second machine, or in CI, before the
# release is published, and record the result in the release review.
#
#   scripts/release-check.sh VERSION [--against DIR] [--sigs DIR] [--ref REF] [--out DIR]
#
#   --against DIR  the release directory (dist/release on the build
#                  machine, or the files downloaded from logline.cloud):
#                  each file this script builds must have the sum DIR's
#                  SHA256SUMS gives it. Without it the sums are printed,
#                  for another run to compare.
#   --sigs DIR     the agent builds' signatures of the release build
#                  (internal/agentbuilds/dist/*.sig on the build machine;
#                  public, the engine serves them). The engine embeds the
#                  agent builds with their signatures, so a rebuild of a
#                  signed release matches only with them.
#   --ref REF      build REF instead of the tag vVERSION (a rehearsal of
#                  the check on a commit that is not tagged yet).
#   --out DIR      where the rebuilt files go (default: a new temporary
#                  directory, kept when the check fails or has nothing to
#                  compare with).
#
# What makes the build reproducible: the toolchain go.mod's toolchain line
# names (GOTOOLCHAIN), -trimpath, -buildvcs=true from a clean clone at the
# tag, CGO_ENABLED=0, fixed GOAMD64 and GOARM64, an empty GOFLAGS, and
# SOURCE_DATE_EPOCH from the tag's commit time for the packages' file
# times. The SBOMs are not compared: they are read from the binary (the
# same binary gives the same components), and each carries its own serial
# number and time of making, as their formats ask.
set -eu

die() { echo "release-check: $*" >&2; exit 2; }

[ $# -ge 1 ] || die "usage: scripts/release-check.sh VERSION [--against DIR] [--sigs DIR] [--ref REF] [--out DIR]"
version=$1
shift
case "$version" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) die "$version is not a release version, such as 1.7.0" ;;
esac
against="" sigs="" ref="v$version" out=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "$1 needs a value"
  case "$1" in
    --against) against=$2 ;;
    --sigs) sigs=$2 ;;
    --ref) ref=$2 ;;
    --out) out=$2 ;;
    *) die "unknown argument $1" ;;
  esac
  shift 2
done
if [ -n "$against" ]; then
  [ -f "$against/SHA256SUMS" ] || die "$against has no SHA256SUMS"
  against=$(cd "$against" && pwd)
fi
if [ -n "$sigs" ]; then
  sigs=$(cd "$sigs" && pwd)
fi

root=$(cd "$(dirname "$0")/.." && pwd)
commit=$(git -C "$root" rev-parse --verify --quiet "$ref^{commit}") || die "no commit $ref in $root"
work=$(mktemp -d "${TMPDIR:-/tmp}/release-check.XXXXXX")
trap 'rm -rf "$work"' EXIT
mine=""
if [ -z "$out" ]; then
  out=$(mktemp -d "${TMPDIR:-/tmp}/release-check-out.XXXXXX")
  mine=1
fi
mkdir -p "$out"
out=$(cd "$out" && pwd)

echo "==> A clean clone at $ref"
git clone --quiet --no-hardlinks "$root" "$work/src"
git -C "$work/src" -c advice.detachedHead=false checkout --quiet "$commit"
src="$work/src"
SOURCE_DATE_EPOCH=$(git -C "$src" log -1 --format=%ct "$commit")
toolchain=$(sed -n 's/^toolchain //p' "$src/go.mod")
[ -n "$toolchain" ] || die "go.mod names no toolchain"
export SOURCE_DATE_EPOCH
GOTOOLCHAIN=$toolchain GOFLAGS="" CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0
export GOTOOLCHAIN GOFLAGS CGO_ENABLED GOAMD64 GOARM64
# A check never signs: the key is the owner's, offline.
LOGLINE_RELEASE_KEY=""
export LOGLINE_RELEASE_KEY
echo "    commit $commit, $(cd "$src" && go version), SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH"

echo "==> The agents"
(cd "$src" && go run ./cmd/mkagents --version "$version" >/dev/null)
if [ -n "$sigs" ]; then
  n=0
  for s in "$sigs"/*.sig; do
    [ -f "$s" ] || continue
    cp "$s" "$src/internal/agentbuilds/dist/"
    n=$((n + 1))
  done
  echo "    $n signatures from $sigs"
fi

echo "==> The call records"
(cd "$src" && go run ./cmd/mkreach --version "$version" >/dev/null)

echo "==> The engine and its packages"
for a in amd64 arm64; do
  (cd "$src" && GOOS=linux GOARCH=$a go build -tags agents,reach -trimpath -buildvcs=true \
    -ldflags "-s -w -X main.version=$version" -o "$out/logline-linux-$a" ./cmd/logline)
  (cd "$src" && go run ./cmd/mkdeb --binary "$out/logline-linux-$a" --arch "$a" --version "$version" --out "$out/" >/dev/null)
done

sum() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

echo "==> Sums"
: > "$out/SHA256SUMS.rebuild"
for f in "logline_${version}_amd64.deb" "logline_${version}_arm64.deb" logline-linux-amd64 logline-linux-arm64; do
  echo "$(sum "$out/$f")  $f" >> "$out/SHA256SUMS.rebuild"
done
cat "$out/SHA256SUMS.rebuild"
echo "    the agent builds the engines embed (programs' SHA-256):"
sed -n 's/.*"file": "\([^"]*\)".*/\1/p' "$src/internal/agentbuilds/dist/manifest.json" > "$work/agent-files"
sed -n 's/.*"sha256": "\([0-9a-f]*\)".*/\1/p' "$src/internal/agentbuilds/dist/manifest.json" > "$work/agent-sums"
paste -d' ' "$work/agent-sums" "$work/agent-files" | sed 's/^/    /'

if [ -z "$against" ]; then
  echo "no --against: nothing compared; the sums are in $out/SHA256SUMS.rebuild"
  exit 0
fi

echo "==> Compared with $against/SHA256SUMS"
fail=0
compared=0
while read -r want name; do
  name=${name#\*}
  case "$name" in
    logline-sbom.*) echo "    $name: not compared (its serial number and time differ by design)"; continue ;;
  esac
  have=$(grep "  $name\$" "$out/SHA256SUMS.rebuild" | cut -d' ' -f1 || true)
  if [ -z "$have" ]; then
    echo "    $name: not rebuilt here"
    continue
  fi
  compared=$((compared + 1))
  if [ "$have" = "$want" ]; then
    echo "    $name: the same, $want"
  else
    echo "    $name: DIFFERS: rebuilt $have, released $want"
    fail=1
  fi
done < "$against/SHA256SUMS"
[ "$compared" -gt 0 ] || die "nothing in $against/SHA256SUMS was rebuilt here"
if [ "$fail" -ne 0 ]; then
  [ -n "$sigs" ] || echo "release-check: without --sigs a signed release's engine cannot match (it embeds the agents' signatures)" >&2
  echo "release-check: the rebuild of $version does not match; the files are in $out" >&2
  exit 1
fi
[ -z "$mine" ] || rm -rf "$out"
echo "release-check: $version rebuilt from $commit matches, file for file"
