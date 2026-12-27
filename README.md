<p align="center">
  <img src="icon.png" width="430">
</p>

<h1 align="center">Vermillion</h1>

Vermillion is an XNU userspace process injector for XNU versions matching OS X 10.7 to macOS 27. It loads dynamic libraries into matching processes before `main` is executed among other utilities. Most restrictions faced when injecting processes, even with reduced security policy or disabled SIP, are not a factor, as Vermillion does not run in userspace.

Vermillion was only tested in as much XNU versions I was able to, bugs are expected on some versions so please report accordingly :)

## Requirements

| Version                          | Requirements                                                                                                                                 |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| OS X 10.7 to 10.9                | 64-bit kernel                                                                                                                                |
| OS X 10.10                       | `kext-dev-mode=1` boot argument                                                                                                              |
| OS X 10.11 or later, Intel       | System Integrity Protection disabled                                                                                                         |
| macOS 11 or later, Apple Silicon | Reduced security with kernel extensions allowed, then System Integrity Protection disabled, and `-arm64e_preview_abi` boot argument          |

Updating and removing require a restart. On macOS 11 or later, the kernel extension must be approved in System Settings after each install or update.

## Tweaks

A tweak is a dynamic library and a property list with the same name in `/Library/Vermillion/Tweaks`. `vrmctl` runs as a background daemon and is used to watch this folder and applies changes to processes started afterwards.

```xml
<dict>
    <key>Filter</key>
    <dict>
        <key>Executables</key>
        <array>
            <string>/bin/hostname</string>
        </array>
    </dict>
</dict>
```

| Key                      | Type    | Description                                                                               |
| ------------------------ | ------- | ----------------------------------------------------------------------------------------- |
| `Filter` / `Executables` | Array   | Executables, by file name or full path with symbolic links resolved                       |
| `Filter` / `Frameworks`  | Array   | Libraries the executable links directly, by file name or by the path in its load commands |
| `Unsandbox`              | Boolean | Matching programs run without their sandbox.                                              |

- A program matches if any entry matches.
- Entries are case sensitive.
- `Frameworks` is not transitive. If a program links library B and B links library C, an entry for B matches and an entry for C does not.
- A process can load up to 64 tweaks and load order is not guaranteed.
- Invalid property lists and libraries that cannot be loaded are reported in the system log.

On Apple Silicon, `/Library/Vermillion` is a symbolic link to `/System/Volumes/Preboot/Vermillion/<system ID>`, because FileVault keeps `/Library` encrypted during startup. The Preboot volume is not encrypted and therefore used.

## libvrmhook

`libvrmhook` is the optional hooking library with a small MobileSubstrate compatible interface for convenience, it includes:

- `MSHookFunction`
- `MSHookMessageEx`
- `MSHookMemory`
- `MSHookIvar`
- `MSGetImageByName`
- `MSFindSymbol`

## Build

`packaging/build.sh` creates `Vermillion.pkg`. It requires Xcode and the OS X 10.9 SDK, at `~/Developer/SDKs/MacOSX10.9.sdk` or the path in `I386_SDK`.

| Folder        | Contents                                      |
| ------------- | --------------------------------------------- |
| `kext/`       | Kernel extension                              |
| `loader/`     | Library that loads the tweaks in each process |
| `libvrmhook/` | Hooking library                               |
| `vrmctl/`     | Filter compiler and folder watcher            |
| `packaging/`  | Installer and `uninstall.sh`                  |

`sudo /Library/Vermillion/uninstall.sh` removes Vermillion. `--tweaks` also removes the tweaks.
