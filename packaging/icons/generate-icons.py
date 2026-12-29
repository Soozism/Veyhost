#!/usr/bin/env python3
"""Generate Veyhost icon assets (PNG set, .ico, .icns) with stdlib only.

Why this exists: the binary icon files cannot travel through every
contribution path (e.g. text-only snapshot pushes), so a fresh clone
or CI checkout may lack packaging/icons/*.png|ico|icns and every
packaging script used to hard-fail on the missing files. This script
regenerates a clean placeholder mark (teal rounded square, white V)
so builds always succeed; it never overwrites existing icons unless
--force is given, so the real artwork wins wherever it is present.

Usage: generate-icons.py [output-dir] [--force]
"""
import struct
import sys
import zlib
from pathlib import Path

SIZES = [16, 32, 48, 64, 128, 256, 512, 1024]


def pixel(x, y, n):
    """RGBA at (x, y) of an n x n icon: rounded teal square + white V."""
    u, v = x / n, y / n
    r = 0.22  # corner radius (fraction)
    cx = min(max(u, r), 1 - r)
    cy = min(max(v, r), 1 - r)
    if (u - cx) ** 2 + (v - cy) ** 2 > r * r:
        return (0, 0, 0, 0)
    # Vertical teal gradient.
    top = (20, 184, 166)
    bottom = (4, 78, 72)
    bg = tuple(int(top[i] + (bottom[i] - top[i]) * v) for i in range(3))
    # White V: two thick strokes meeting near the bottom centre.
    def dist_to_segment(px, py, ax, ay, bx, by):
        dx, dy = bx - ax, by - ay
        t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
        return ((px - (ax + t * dx)) ** 2 + (py - (ay + t * dy)) ** 2) ** 0.5

    d = min(
        dist_to_segment(u, v, 0.28, 0.26, 0.50, 0.76),
        dist_to_segment(u, v, 0.72, 0.26, 0.50, 0.76),
    )
    if d < 0.055:
        return (255, 255, 255, 255)
    return (*bg, 255)


def png_bytes(n):
    raw = b"".join(
        b"\x00" + b"".join(bytes(pixel(x, y, n)) for x in range(n))
        for y in range(n)
    )

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def ico_bytes(pngs):
    """ICO container with PNG-compressed entries (Vista+)."""
    entries = [(s, pngs[s]) for s in (16, 32, 48, 64, 128, 256)]
    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = len(header) + 16 * len(entries)
    directory = b""
    body = b""
    for size, data in entries:
        directory += struct.pack(
            "<BBBBHHII",
            0 if size >= 256 else size,
            0 if size >= 256 else size,
            0, 0, 1, 32, len(data), offset,
        )
        body += data
        offset += len(data)
    return header + directory + body


def icns_bytes(pngs):
    """ICNS container with PNG entries."""
    types = {16: b"icp4", 32: b"icp5", 128: b"ic07", 256: b"ic08",
             512: b"ic09", 1024: b"ic10"}
    body = b"".join(
        tag + struct.pack(">I", len(pngs[size]) + 8) + pngs[size]
        for size, tag in types.items()
    )
    return b"icns" + struct.pack(">I", len(body) + 8) + body


def main():
    args = [a for a in sys.argv[1:] if a != "--force"]
    force = "--force" in sys.argv
    out = Path(args[0]) if args else Path(__file__).resolve().parent
    out.mkdir(parents=True, exist_ok=True)
    pngs = {s: png_bytes(s) for s in SIZES}
    files = {f"veyhost-{s}.png": pngs[s] for s in SIZES}
    files["veyhost.png"] = pngs[512]
    files["veyhost.ico"] = ico_bytes(pngs)
    files["veyhost.icns"] = icns_bytes(pngs)
    for name, data in files.items():
        path = out / name
        if path.exists() and not force:
            print(f"keep existing {path}")
            continue
        path.write_bytes(data)
        print(f"generated {path} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
