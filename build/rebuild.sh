#!/usr/bin/env bash
# Rebuild a release from source, in the pinned build container, and compare it with the published APK (R10).
#   build/rebuild.sh <tag-or-commit> [release.apk]
# It clones the repository, builds the container image from that commit's build/Dockerfile, builds the unsigned APK in
# it (build/build-release.sh) and, if you give the release APK, checks with `apksigcopier compare` that the release is
# that build plus a signature and nothing else. If it is not, diffoscope's report says where. See docs/REBUILDING.md.
# Needs docker and git, about 20 GB of disk and one to two hours. Nothing is installed on this machine.
# Environment: IPP_REPO (what to clone), IPP_REBUILD_DIR (default ./ipp-rebuild: it must not exist yet).
set -euo pipefail
REF="${1:?usage: rebuild.sh <tag-or-commit> [release.apk]}"
RELEASE_APK="${2:-}"
REPO="${IPP_REPO:-https://github.com/smart-social-contracts/ic-passport-proof}"
WORK="${IPP_REBUILD_DIR:-$PWD/ipp-rebuild}"

fail() { echo "rebuild: $*" >&2; exit 1; }
command -v docker > /dev/null || fail "docker is needed"
command -v git > /dev/null || fail "git is needed"
[ -z "$RELEASE_APK" ] || [ -f "$RELEASE_APK" ] || fail "$RELEASE_APK is not a file"
[ ! -e "$WORK" ] || fail "$WORK exists; remove it or set IPP_REBUILD_DIR to a new directory"

mkdir -p "$WORK/build" "$WORK/out"
git clone --quiet "$REPO" "$WORK/source"
git -C "$WORK/source" -c advice.detachedHead=false checkout --quiet "$REF"
COMMIT="$(git -C "$WORK/source" rev-parse HEAD)"
echo "rebuild: $REF is commit $COMMIT"

# The Dockerfile pins the base image by digest and every download by sha256. The image is built here, from the
# commit being checked, so nothing is trusted that the commit does not show.
IMAGE="ipp-build:${COMMIT:0:12}"
docker build --file "$WORK/source/build/Dockerfile" --tag "$IMAGE" "$WORK/source"

run() { docker run --rm --user "$(id -u):$(id -g)" "$@"; }
run -v "$WORK/source:/source:ro" -v "$WORK/build:/build" -v "$WORK/out:/out" "$IMAGE" /source/build/build-release.sh

UNSIGNED="$(ls "$WORK"/out/*-unsigned.apk)"
echo "rebuild: built $UNSIGNED"
if [ -z "$RELEASE_APK" ]; then
  echo "rebuild: no release APK given. Compare the sha256 of the build with the release's SHA256SUMS:"
  sha256sum "$UNSIGNED"
  exit 0
fi
run -v "$WORK/source:/source:ro" -v "$WORK/out:/out" -v "$(realpath "$RELEASE_APK"):/release.apk:ro" "$IMAGE" \
  /source/build/compare-release.sh /release.apk "/out/$(basename "$UNSIGNED")" /out
