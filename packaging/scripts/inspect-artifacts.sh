#!/usr/bin/env sh
set -eu

DIST_DIR="${1:-dist}"

require_one() {
  pattern="$1"
  matches=$(find "$DIST_DIR" -maxdepth 1 -type f -name "$pattern" | sort)
  count=$(printf '%s\n' "$matches" | sed '/^$/d' | wc -l | tr -d ' ')
  if [ "$count" -ne 1 ]; then
    echo "expected exactly one artifact matching $pattern in $DIST_DIR, found $count" >&2
    printf '%s\n' "$matches" >&2
    exit 1
  fi
  printf '%s\n' "$matches"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "required inspection command not found: $1" >&2
    exit 1
  fi
}

grep_listing() {
  listing="$1"
  expected="$2"
  if ! grep -q "$expected" "$listing"; then
    echo "artifact listing $listing missing expected path: $expected" >&2
    exit 1
  fi
}

reject_cache_files() {
  listing="$1"
  if grep -E '(__pycache__/|\.pyc$)' "$listing" >/dev/null 2>&1; then
    echo "artifact listing $listing contains generated Python cache files" >&2
    grep -E '(__pycache__/|\.pyc$)' "$listing" >&2
    exit 1
  fi
}

tarball=$(require_one 'skynet-edr-*.tar.gz')
deb=$(require_one 'skynet-edr_*.deb')
rpm=$(require_one 'skynet-edr-*.rpm')
arch=$(require_one 'skynet-edr-*.pkg.tar.zst')
version=$(basename "$deb" | sed -E 's/^skynet-edr_([^_]+)_.*/\1/')
deb_rpm_version=$(printf '%s' "$version" | sed 's/-/~/')
arch_version=$(printf '%s' "$version" | tr '-' '.')

mkdir -p "$DIST_DIR/inspection"

require_cmd tar
tar -tzf "$tarball" > "$DIST_DIR/inspection/tarball.txt"
reject_cache_files "$DIST_DIR/inspection/tarball.txt"
grep_listing "$DIST_DIR/inspection/tarball.txt" '/bin/skynet-edr$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/bin/skynet-edr-daemon$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/SHA256SUMS$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/THIRD_PARTY_NOTICES$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/skynet-edr-install-hermes-plugin.sh$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/skynet-edr-hermes-enroll.py$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/skynet-edr-hermes-enrollment-adapter.py$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/manifest.json$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/skynet-edr/__init__.py$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/skynet-edr/plugin.yaml$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/skynet-edr/README.md$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/skynet-edr/dashboard/manifest.json$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/skynet-edr/dashboard/plugin.js$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/skynet-edr/dashboard/plugin_api.py$'
grep_listing "$DIST_DIR/inspection/tarball.txt" '/integrations/hermes/skynet-edr/desktop/plugin.js$'

require_cmd dpkg-deb
dpkg-deb --contents "$deb" > "$DIST_DIR/inspection/deb.txt"
reject_cache_files "$DIST_DIR/inspection/deb.txt"
python3 packaging/scripts/validate-artifact-listing.py \
  --format deb "$DIST_DIR/inspection/deb.txt"
if [ "$(dpkg-deb -f "$deb" Version)" != "$deb_rpm_version" ]; then
  echo "deb metadata version does not match native release version: $(dpkg-deb -f "$deb" Version) != $deb_rpm_version" >&2
  exit 1
fi
dpkg-deb --info "$deb" > "$DIST_DIR/inspection/deb-info.txt"
dpkg-deb --field "$deb" Package Version Architecture Depends \
  > "$DIST_DIR/inspection/deb-fields.txt"
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/bin/skynet-edr$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/bin/skynet-edr-daemon$'
grep_listing "$DIST_DIR/inspection/deb.txt" './etc/skynet-edr/config.toml$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/lib/systemd/system/skynet-edr.service$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/bin/skynet-edr-install-hermes-plugin$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/bin/skynet-edr-hermes-enroll$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/libexec/skynet-edr/hermes-enrollment-adapter.py$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/libexec/skynet-edr/deploy-verify$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/licenses/skynet-edr/THIRD_PARTY_NOTICES$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/manifest.json$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/skynet-edr/__init__.py$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/skynet-edr/plugin.yaml$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/skynet-edr/README.md$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/manifest.json$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/plugin.js$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/plugin_api.py$'
grep_listing "$DIST_DIR/inspection/deb.txt" './usr/share/skynet-edr/hermes-plugin/skynet-edr/desktop/plugin.js$'

require_cmd rpm
rpm -qpl "$rpm" > "$DIST_DIR/inspection/rpm.txt"
rpm -qplv "$rpm" > "$DIST_DIR/inspection/rpm-verbose.txt"
rpm -qpi "$rpm" > "$DIST_DIR/inspection/rpm-info.txt"
rpm -qp --scripts "$rpm" > "$DIST_DIR/inspection/rpm-scripts.txt"
rpm -qpR "$rpm" > "$DIST_DIR/inspection/rpm-requires.txt"
rpm_version=$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$rpm")
if [ "$rpm_version" != "$deb_rpm_version-1" ]; then
  echo "rpm metadata version does not match native release version: $rpm_version != $deb_rpm_version-1" >&2
  exit 1
fi
reject_cache_files "$DIST_DIR/inspection/rpm.txt"
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/bin/skynet-edr$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/licenses/skynet-edr/THIRD_PARTY_NOTICES$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/bin/skynet-edr-daemon$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/etc/skynet-edr/config.toml$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/lib/systemd/system/skynet-edr.service$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/bin/skynet-edr-install-hermes-plugin$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/bin/skynet-edr-hermes-enroll$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/libexec/skynet-edr/hermes-enrollment-adapter.py$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/libexec/skynet-edr/deploy-verify$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/manifest.json$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/skynet-edr/__init__.py$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/skynet-edr/plugin.yaml$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/skynet-edr/README.md$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/manifest.json$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/plugin.js$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/plugin_api.py$'
grep_listing "$DIST_DIR/inspection/rpm.txt" '^/usr/share/skynet-edr/hermes-plugin/skynet-edr/desktop/plugin.js$'

require_cmd zstd
tar --zstd -tf "$arch" > "$DIST_DIR/inspection/archlinux.txt"
tar --zstd -xOf "$arch" .PKGINFO > "$DIST_DIR/inspection/archlinux-pkginfo.txt"
arch_pkgver=$(sed -n 's/^pkgver = //p' "$DIST_DIR/inspection/archlinux-pkginfo.txt")
if [ "$arch_pkgver" != "$arch_version-1" ]; then
  echo "Arch metadata version does not match native release version: $arch_pkgver != $arch_version-1" >&2
  exit 1
fi
reject_cache_files "$DIST_DIR/inspection/archlinux.txt"
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/bin/skynet-edr$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/licenses/skynet-edr/THIRD_PARTY_NOTICES$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/bin/skynet-edr-daemon$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^etc/skynet-edr/config.toml$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/lib/systemd/system/skynet-edr.service$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/bin/skynet-edr-install-hermes-plugin$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/bin/skynet-edr-hermes-enroll$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/libexec/skynet-edr/hermes-enrollment-adapter.py$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/libexec/skynet-edr/deploy-verify$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/manifest.json$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/skynet-edr/__init__.py$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/skynet-edr/plugin.yaml$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/skynet-edr/README.md$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/manifest.json$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/plugin.js$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/skynet-edr/dashboard/plugin_api.py$'
grep_listing "$DIST_DIR/inspection/archlinux.txt" '^usr/share/skynet-edr/hermes-plugin/skynet-edr/desktop/plugin.js$'

(
  cd "$DIST_DIR"
  sha256sum \
    "$(basename "$tarball")" \
    "$(basename "$deb")" \
    "$(basename "$rpm")" \
    "$(basename "$arch")" \
    > checksums.txt
)

echo "artifact inspection passed"
