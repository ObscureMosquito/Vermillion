#!/bin/sh

HOME_DIR=/Library/Vermillion
REAL_DIR=$(cd "$HOME_DIR" 2>/dev/null && pwd -P)
REAL_DIR=${REAL_DIR:-$HOME_DIR}
PLIST=/Library/LaunchDaemons/com.skyglow.vermillion.plist
KEXT_ID=com.skyglow.Vermillion

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this as root: sudo $HOME_DIR/uninstall.sh" >&2
    exit 1
fi

launchctl unload "$PLIST" 2>/dev/null

rm -f "$PLIST"
rm -rf /System/Library/Extensions/Vermillion.kext /Library/Extensions/Vermillion.kext 2>/dev/null
rm -f "$HOME_DIR/loader.dylib" "$HOME_DIR/libvrmhook.dylib" "$HOME_DIR/vrmctl" "$HOME_DIR/manifest" "$HOME_DIR"/manifest.* "$HOME_DIR"/*.new
sysctl -w vermillion.reload=1 >/dev/null 2>&1

if [ "$1" = "--tweaks" ]; then
    rm -rf "$HOME_DIR/Tweaks"
fi

LEFT=0

for ITEM in "$PLIST" /System/Library/Extensions/Vermillion.kext /Library/Extensions/Vermillion.kext "$HOME_DIR/loader.dylib" "$HOME_DIR/libvrmhook.dylib" "$HOME_DIR/vrmctl" "$HOME_DIR/manifest"; do
    if [ -e "$ITEM" ]; then
        echo "Could not remove $ITEM" >&2
        LEFT=1
    fi
done

if [ "$LEFT" = 1 ]; then
    exit 1
fi

rm -f "$HOME_DIR/uninstall.sh"
rmdir "$REAL_DIR/Tweaks" "$REAL_DIR" 2>/dev/null

if [ ! -d "$REAL_DIR" ] && [ -L "$HOME_DIR" ]; then
    rm -f "$HOME_DIR"

    if [ "$REAL_DIR" != "$HOME_DIR" ]; then
        rmdir "${REAL_DIR%/*}" 2>/dev/null
    fi
fi

pkgutil --forget com.skyglow.vermillion >/dev/null 2>&1
touch -c /System/Library/Extensions /Library/Extensions 2>/dev/null

if [ -x /usr/bin/kmutil ]; then
    kmutil rebuild </dev/null >/dev/null 2>&1
fi

echo "Vermillion has been removed."

if [ -d "$HOME_DIR/Tweaks" ]; then
    echo "Your tweaks are still in $HOME_DIR/Tweaks."
fi

if kextstat 2>/dev/null | grep -q "$KEXT_ID"; then
    echo "Restart to finish."
fi

exit 0
