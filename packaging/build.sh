#!/bin/sh

set -e

cd "$(dirname "$0")/.."

make -C loader
make -C libvrmhook
make -C vrmctl

rm -rf kext/build
xcodebuild -project kext/Vermillion.xcodeproj -target Vermillion -configuration Release build

SCRIPTS="$(mktemp -d)"
PACKAGES="$(mktemp -d)"
trap 'rm -rf "$SCRIPTS" "$PACKAGES"' EXIT
FILES="$SCRIPTS/files"
mkdir "$FILES"

cp packaging/scripts/postinstall "$SCRIPTS/"
cp loader/loader.dylib libvrmhook/libvrmhook.dylib vrmctl/vrmctl packaging/uninstall.sh packaging/com.skyglow.vermillion.plist "$FILES/"
cp -R kext/build/Release/Vermillion.kext "$FILES/"
codesign --remove-signature "$FILES/Vermillion.kext"

chmod +x "$SCRIPTS/postinstall" "$FILES/uninstall.sh"

pkgbuild --nopayload \
         --identifier com.skyglow.vermillion \
         --version 1.0 \
         --scripts "$SCRIPTS" \
         "$PACKAGES/vermillion-component.pkg"

productbuild --distribution packaging/Distribution.xml \
             --resources packaging/resources \
             --package-path "$PACKAGES" \
             Vermillion.pkg

echo "built Vermillion.pkg"
