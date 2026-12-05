#!/usr/bin/env bash
# Builds the upstream NInfer image that system/modules/qwen4-ninfer.nix runs.
# nvcc needs ~20 GB at --parallel 6: on taipan, stop llama-swap first and
# set NINFER_BUILD_MEMORY=22g.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 NEW_BUILD_DIRECTORY [NEW_IMAGE_ARCHIVE]" >&2
  exit 2
fi

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="$1"
engine="${CONTAINER_ENGINE:-podman}"
revision="7475be956c7e6e59875a955f49117318944a9d96"
dockerfile_patch="$repo_dir/system/modules/qwen4-ninfer-dockerfile.patch"
image="localhost/ninfer:qwen4-${revision:0:7}"
build_options=(--network=host)
if [[ -n "${NINFER_BUILD_MEMORY:-}" ]]; then
  build_options+=(--memory="$NINFER_BUILD_MEMORY" --memory-swap="$NINFER_BUILD_MEMORY")
fi

if [[ -e "$build_dir" || -L "$build_dir" ]]; then
  echo "Build directory must be new: $build_dir" >&2
  exit 1
fi
if [[ $# -eq 2 && ( -e "$2" || -L "$2" ) ]]; then
  echo "Image archive must be new: $2" >&2
  exit 1
fi

git clone --filter=blob:none --no-checkout https://github.com/Neroued/ninfer.git "$build_dir"
git -C "$build_dir" checkout --detach "$revision"
git -C "$build_dir" apply "$dockerfile_patch"

"$engine" build "${build_options[@]}" --tag "$image" "$build_dir"
if [[ $# -eq 2 ]]; then
  "$engine" save --output "$2" "$image"
fi
echo "Built image: $image"
