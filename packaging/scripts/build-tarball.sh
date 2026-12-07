#!/usr/bin/env sh
set -eu

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  IFS= read -r SOURCE_DATE_EPOCH < packaging/SOURCE_DATE_EPOCH || SOURCE_DATE_EPOCH=""
fi
case "$SOURCE_DATE_EPOCH" in
  ''|*[!0-9]*)
    echo "SOURCE_DATE_EPOCH must be a non-negative integer or present in packaging/SOURCE_DATE_EPOCH" >&2
    exit 1
    ;;
esac
export SOURCE_DATE_EPOCH
. packaging/scripts/reproducible-rust-env.sh

mkdir -p dist
cargo build --locked --release --workspace --bins

VERSION="${SKYNET_EDR_PRODUCT_VERSION:-$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json,sys; data=json.load(sys.stdin); print(next(p["version"] for p in data["packages"] if p["name"] == "skynet-edr-cli"))')}"
TARGET="${SKYNET_EDR_TARGET:-$(rustc -vV | awk '/host:/ {print $2}')}"
NAME="skynet-edr-${VERSION}-${TARGET}"
ROOT="dist/${NAME}"
CARGO_RELEASE_DIR="${CARGO_TARGET_DIR:-target}/release"
STAGED_HERMES_PLUGIN="$ROOT/integrations/hermes/skynet-edr"

rm -rf "$ROOT"
install -d "$ROOT/bin" "$ROOT/packaging/config" "$ROOT/packaging/systemd" "$ROOT/packaging/sysusers" "$ROOT/packaging/tmpfiles" "$ROOT/packaging/tarball" "$ROOT/docs" "$ROOT/integrations/hermes"
install -m 0755 "$CARGO_RELEASE_DIR/skynet-edr" "$ROOT/bin/skynet-edr"
install -m 0755 "$CARGO_RELEASE_DIR/skynet-edr-daemon" "$ROOT/bin/skynet-edr-daemon"
install -m 0644 packaging/config/config.toml "$ROOT/packaging/config/config.toml"
install -m 0644 packaging/systemd/skynet-edr.service "$ROOT/packaging/systemd/skynet-edr.service"
install -m 0644 packaging/sysusers/skynet-edr.conf "$ROOT/packaging/sysusers/skynet-edr.conf"
install -m 0644 packaging/tmpfiles/skynet-edr.conf "$ROOT/packaging/tmpfiles/skynet-edr.conf"
install -m 0755 packaging/tarball/install.sh "$ROOT/install.sh"
install -m 0755 packaging/tarball/uninstall.sh "$ROOT/uninstall.sh"
install -m 0755 packaging/tarball/install.sh "$ROOT/packaging/tarball/install.sh"
install -m 0755 packaging/tarball/uninstall.sh "$ROOT/packaging/tarball/uninstall.sh"
install -m 0755 packaging/scripts/skynet-edr-install-hermes-plugin.sh "$ROOT/skynet-edr-install-hermes-plugin.sh"
install -m 0755 packaging/scripts/skynet-edr-hermes-enroll.py "$ROOT/skynet-edr-hermes-enroll.py"
install -m 0755 packaging/scripts/skynet-edr-hermes-enrollment-adapter.py "$ROOT/skynet-edr-hermes-enrollment-adapter.py"
if [ -e "$STAGED_HERMES_PLUGIN" ] || [ -L "$STAGED_HERMES_PLUGIN" ]; then
  echo "Hermes plugin destination must be absent before staging: $STAGED_HERMES_PLUGIN" >&2
  exit 1
fi
packaging/scripts/stage-hermes-plugin-payload.sh integrations/hermes/skynet-edr "$STAGED_HERMES_PLUGIN"
python3 packaging/scripts/create-hermes-plugin-manifest.py \
  "$STAGED_HERMES_PLUGIN" "$ROOT/integrations/hermes/manifest.json" "$VERSION"
install -m 0644 README.md "$ROOT/README.md"
install -m 0644 docs/INSTALL.md "$ROOT/docs/INSTALL.md"
install -m 0644 docs/PACKAGING.md "$ROOT/docs/PACKAGING.md"
install -m 0644 docs/INSTALL.md "$ROOT/README.install.md"
install -m 0644 LICENSE "$ROOT/LICENSE"
install -m 0644 THIRD_PARTY_NOTICES "$ROOT/THIRD_PARTY_NOTICES"

(
  cd "$ROOT"
  sha256sum \
    THIRD_PARTY_NOTICES \
    bin/skynet-edr \
    bin/skynet-edr-daemon \
    install.sh \
    uninstall.sh \
    skynet-edr-install-hermes-plugin.sh \
    skynet-edr-hermes-enroll.py \
    skynet-edr-hermes-enrollment-adapter.py \
    integrations/hermes/skynet-edr/plugin.yaml \
    integrations/hermes/skynet-edr/__init__.py \
    integrations/hermes/skynet-edr/README.md \
    integrations/hermes/skynet-edr/dashboard/manifest.json \
    integrations/hermes/skynet-edr/dashboard/plugin.js \
    integrations/hermes/skynet-edr/dashboard/plugin_api.py \
    integrations/hermes/skynet-edr/desktop/plugin.js \
    integrations/hermes/manifest.json \
    > SHA256SUMS
)

tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
  -czf "dist/${NAME}.tar.gz" -C dist "$NAME"
echo "built dist/${NAME}.tar.gz"
