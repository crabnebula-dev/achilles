#!/usr/bin/env bash
#
# Rebuild achilles-fixture_1.0.0_all.deb, the fixture for
# `a_deb_from_dpkg_deb_unpacks` in ../real_packages.rs.
#
#   crates/pkg/tests/fixtures/make-deb.sh
#
# Needs dpkg-deb (`brew install dpkg` on macOS). The same dpkg-deb version
# gives the same bytes; another version may not, so check the test still
# passes and say so in the commit if the file changes.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

root="$work/root"
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/doc/achilles-fixture"

cat >"$root/DEBIAN/control" <<'EOF'
Package: achilles-fixture
Version: 1.0.0
Architecture: all
Maintainer: achilles tests <tests@example.invalid>
Description: Test fixture for the achilles pkg crate
EOF

printf '#!/bin/sh\necho hello\n' >"$root/usr/bin/hello"
chmod 755 "$root/usr/bin/hello"
printf 'fixture readme\n' >"$root/usr/share/doc/achilles-fixture/README"
ln -s hello "$root/usr/bin/hi"

# COPYFILE_DISABLE keeps macOS from adding AppleDouble `._*` members;
# SOURCE_DATE_EPOCH and --root-owner-group fix the timestamps and owners.
COPYFILE_DISABLE=1 SOURCE_DATE_EPOCH=1700000000 \
  dpkg-deb --root-owner-group -Zxz --build "$root" "$here/achilles-fixture_1.0.0_all.deb"
