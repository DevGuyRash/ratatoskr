# The installers for macOS and Windows

PRD §7.8 asks for "a signed installer or a signed package for the platform's package manager". Linux has a Debian package. `xtask/src/installer.rs` makes the other two from the archive that `cargo xtask package` made on that system. All pages were read on 2026-12-30. Neither has run yet.

| | macOS | Windows |
|---|---|---|
| Tool | `pkgbuild`, part of macOS | WiX 5.0.2, `xtask/installer.wxs` |
| Programs | `/Library/Ratatoskr/COMPONENT` | `%ProgramFiles%\Ratatoskr Programs\COMPONENT` |
| Path | a file in `/etc/paths.d` | the system's `PATH`, taken back on removal |
| Upgrade | the same identifier with a later version | the same upgrade code; an older version is refused |

- `pkgbuild --root` packs a tree, `--ownership recommended` is its default and gives the files to root, and `--version` "defaults to zero", which would break the checks of an upgrade: <https://keith.github.io/xcode-man-pages/pkgbuild.1.html>.
- `/usr/local/bin` is not used, because on some Macs the first account owns it. Root runs `rtk install --system` from the package, so nobody else may be able to replace that program.
- WiX's `Files` takes a whole tree by `**`: <https://docs.firegiant.com/wix/schema/wxs/files/>. `Environment` with `Part="last"` appends, and `Permanent="no"` takes it back: <https://docs.firegiant.com/wix/schema/wxs/environment/>.
- WiX 6 and later ask a fee of organizations that earn money with it, and 7 wants its licence accepted before it builds: <https://docs.firegiant.com/wix/osmf/>. Version 5.0.2 does neither. It builds the package and leaves no code of its own in it.
- An installer holds the time it was made, so its bytes can't be compared between signers. What is in it can.
