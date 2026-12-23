#!/usr/bin/env bash
set -euo pipefail

PREFIX="${1:-${HOME}/.local}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "${PREFIX}/bin" "${PREFIX}/include"

if [ ! -x "${REPO_DIR}/bin/pseal" ]; then
  make -C "${REPO_DIR}" bin/pseal
fi

install -m 0755 "${REPO_DIR}/bin/pseal" "${PREFIX}/bin/pseal"
install -m 0644 "${REPO_DIR}/include/pseal_abi.h" "${PREFIX}/include/pseal_abi.h"

echo "Installed pseal to ${PREFIX}/bin/pseal and ${PREFIX}/include/pseal_abi.h"
