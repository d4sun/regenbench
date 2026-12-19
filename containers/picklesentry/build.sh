#!/usr/bin/env bash
set -e

# Build the PickleSentry independent scanner container image.
# Usage: ./build.sh [VERSION]
IMAGE=regenbench/picklesentry
VERSION="${1:-0.1.0}"
DIR="$(cd "$(dirname "$0")" && pwd)"

TAGS=(-t "${IMAGE}:${VERSION}")
if [ "$#" -eq 0 ]; then
  TAGS+=(-t "${IMAGE}:latest")
fi

docker build "${TAGS[@]}" "$DIR"
echo "Built ${IMAGE}:${VERSION}"
