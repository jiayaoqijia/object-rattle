#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
oracle() { cargo run --locked -j2 --manifest-path tests/oracle/Cargo.toml -- "$@"; }
oracle build/fixtures.bin
bazel-bin/tests/object_test/object_test build/fixtures.bin build/written.bin
oracle --readback build/written.bin
