Veyhost portable build
======================

Run the `veyhost` executable in this folder. The empty
`veyhost.portable` marker file next to it makes Veyhost keep
everything — encrypted vault, settings, crash log, update staging —
in the `data/` folder beside the executable instead of the OS
profile directory. Nothing is written elsewhere; delete the folder
and it is gone. Move the folder and your vault moves with it.

To switch an existing install to portable data, copy your vault
file into `data/` before first launch (see docs/packaging.md).
Removing the marker (and the `data/` folder) returns to the
platform data directory.

Portable builds update themselves in place from Settings → Updates
(signed manifest, SHA-256-verified, previous binary kept as
rollback until the new one starts).
