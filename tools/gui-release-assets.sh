#!/usr/bin/env bash
# Stage the desktop app's release assets from an `nsgo build` output.
#
# usage: tools/gui-release-assets.sh <version> <nsgo releases dir> <out dir>
#
# NSGo names its files sscheck-<version>-<os>-<arch>.<ext>. They are renamed
# sscheck-gui-<version>-... so they cannot collide with GoReleaser's assets in
# the same GitHub release. install.sh, install.ps1 and the per-file .sha256
# files are left out; one sscheck-gui-checksums.txt covers the staged files.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <version> <nsgo releases dir> <out dir>" >&2
  exit 2
fi
version=$1
src=$2
out=$3

mkdir -p "$out"
count=0
for ext in dmg deb pkg.tar.gz AppImage AppImage.zsync; do
  for f in "$src"/sscheck-"$version"-*."$ext"; do
    [ -e "$f" ] || continue
    base=$(basename "$f")
    cp "$f" "$out/sscheck-gui-${base#sscheck-}"
    count=$((count + 1))
  done
done
if [ "$count" -eq 0 ]; then
  echo "no sscheck-$version-* assets in $src" >&2
  exit 1
fi

# The .zsync names the file to fetch (Filename and URL, relative to the
# .zsync); keep them in step with the renamed AppImage so AppImageUpdate works.
for z in "$out"/*.AppImage.zsync; do
  [ -e "$z" ] || continue
  perl -pi -e 's/^(Filename|URL): sscheck-/$1: sscheck-gui-/ if $. <= 12' "$z"
done

(
  cd "$out"
  rm -f sscheck-gui-checksums.txt
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum sscheck-gui-* > sscheck-gui-checksums.txt
  else
    shasum -a 256 sscheck-gui-* > sscheck-gui-checksums.txt
  fi
)
