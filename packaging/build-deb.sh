#!/usr/bin/env bash

set -euo pipefail

ORIG_DIR="$(pwd)"
trap 'cd "${ORIG_DIR}"' EXIT

cd "$(dirname "${BASH_SOURCE[0]}")"

BUILD_DIR="deb/build"
DEB_SRC_DIR="${BUILD_DIR}/deb_src"
VERSION="$(tr -d '[:space:]' < ../VERSION)"

rm -rf "${BUILD_DIR}"
mkdir -p "${DEB_SRC_DIR}/cli" "${DEB_SRC_DIR}/kernel" "${DEB_SRC_DIR}/deploy"

cp -a deb/debian "${DEB_SRC_DIR}/debian"
chmod +x "${DEB_SRC_DIR}/debian/rules"

cp -a ../deploy/. "${DEB_SRC_DIR}/deploy/"

cp -a ../cli/CMakeLists.txt ../cli/*.cpp ../cli/*.h ../cli/config ../cli/executors ../cli/tools "${DEB_SRC_DIR}/cli/"
sed -i '/^# Project version getting$/d' "${DEB_SRC_DIR}/cli/CMakeLists.txt"
sed -i '/^file(READ .*VERSION/d' "${DEB_SRC_DIR}/cli/CMakeLists.txt"
sed -i "s|^string(STRIP .*TUNSTAR_VERSION.*|set(TUNSTAR_VERSION \"${VERSION}\")|" "${DEB_SRC_DIR}/cli/CMakeLists.txt"

cp -a ../kernel/Makefile ../kernel/*.c ../kernel/*.h "${DEB_SRC_DIR}/kernel/"
sed -i '/^TUNSTAR_VERSION_FILE :=/d' "${DEB_SRC_DIR}/kernel/Makefile"
sed -i "s|^TUNSTAR_VERSION ?=.*|TUNSTAR_VERSION := ${VERSION}|" "${DEB_SRC_DIR}/kernel/Makefile"

cd deb
./parse_changelog_deb.sh
cd ..

cd ${DEB_SRC_DIR}
dpkg-buildpackage -b -us -uc

