"""Draws the icon set of the app from the root drawing roots-03.

The script needs only Python 3. Run it in this directory:

    python3 icon.py          writes the files into app/src-tauri/icons
    python3 icon.py --check  draws twice and compares with the files there
    python3 icon.py --twice  draws twice and compares the two results
"""

import math
import re
import struct
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
DRAWING = HERE.parent / "roots" / "roots-03.svg"
ICONS = HERE.parent.parent.parent / "src-tauri" / "icons"

FOG = (0xD8, 0xE1, 0xD9)
INK = (0x0F, 0x22, 0x20)
ROOTS = (0x47, 0x64, 0x68)
ACCENT = (0x81, 0x42, 0x23)

TRUNK = 691.1
TIP = (718.5, 474.0)
SUB = 4


def polygons():
    path = re.search(r' d="([^"]+)"', DRAWING.read_text(encoding="utf-8")).group(1)
    found = []
    for part in path.split("M")[1:]:
        numbers = [float(n) for n in re.findall(r"-?\d+(?:\.\d+)?", part)]
        found.append(list(zip(numbers[0::2], numbers[1::2])))
    return found


class Layer:
    """The share of each pixel that one shape covers, from 0 to 1."""

    def __init__(self, size):
        self.size = size
        self.rows = [[0.0] * size for _ in range(size)]

    def span(self, sub_row, left, right):
        size = self.size
        left, right = max(left, 0.0), min(right, float(size))
        if right <= left:
            return
        row = self.rows[sub_row // SUB]
        weight = 1.0 / SUB
        first, last = int(left), min(int(right), size - 1)
        if first == last:
            row[first] += (right - left) * weight
            return
        row[first] += (first + 1 - left) * weight
        for x in range(first + 1, last):
            row[x] += weight
        row[last] += (right - last) * weight

    def fill(self, shapes):
        size = self.size
        crossings = [[] for _ in range(size * SUB)]
        for points in shapes:
            for (x0, y0), (x1, y1) in zip(points, points[1:] + points[:1]):
                if y0 == y1:
                    continue
                if y0 > y1:
                    x0, y0, x1, y1 = x1, y1, x0, y0
                first = max(math.ceil(y0 * SUB - 0.5), 0)
                last = min(math.ceil(y1 * SUB - 0.5), size * SUB)
                slope = (x1 - x0) / (y1 - y0)
                for sub_row in range(first, last):
                    y = (sub_row + 0.5) / SUB
                    crossings[sub_row].append(x0 + (y - y0) * slope)
        for sub_row, xs in enumerate(crossings):
            xs.sort()
            for left, right in zip(xs[0::2], xs[1::2]):
                self.span(sub_row, left, right)
        return self

    def rounded(self, left, top, right, bottom, radius):
        for sub_row in range(self.size * SUB):
            y = (sub_row + 0.5) / SUB
            if y < top or y > bottom:
                continue
            away = max(top + radius - y, y - (bottom - radius), 0.0)
            inset = radius - math.sqrt(max(radius * radius - away * away, 0.0))
            self.span(sub_row, left + inset, right - inset)
        return self

    def disc(self, x, y, radius):
        return self.rounded(x - radius, y - radius, x + radius, y + radius, radius)


def draw(size, plate):
    """Returns the RGBA bytes of the icon. `plate` is 'square' or 'mac'."""
    if plate == "mac":
        edge = size * 100 / 1024
        radius = size * 185 / 1024
    else:
        edge = 0.0
        radius = size * 0.1
    side = size - 2 * edge
    shape = Layer(size).rounded(edge, edge, size - edge, size - edge, radius)

    small = size <= 48
    ground = edge + side * (0.2 if small else 0.22)
    line = max(side * (0.05 if small else 0.012), 1.0)
    reach = side * (0.58 if small else 0.56)
    scale = reach / TIP[1]
    if small:
        scale *= 1.9
    centre = size / 2

    def place(point):
        return (centre + (point[0] - TRUNK) * scale, ground + point[1] * scale)

    roots = Layer(size).fill([[place(p) for p in points] for points in polygons()])
    soil = Layer(size).rounded(edge, ground - line, size - edge, ground, 0.0)
    dot_at = (centre, ground + reach + side * 0.035) if small else place(TIP)
    dot = Layer(size).disc(dot_at[0], dot_at[1], side * (0.085 if small else 0.036))

    pixels = bytearray()
    for y in range(size):
        for x in range(size):
            inside = min(shape.rows[y][x], 1.0)
            colour = FOG
            for layer, paint, gain in ((roots, ROOTS, 1.6 if small else 1.0), (soil, INK, 1.0), (dot, ACCENT, 1.0)):
                share = min(layer.rows[y][x] * gain, 1.0)
                if share > 0.0:
                    colour = tuple(c + (p - c) * share for c, p in zip(colour, paint))
            pixels += bytes(int(c + 0.5) for c in colour)
            pixels.append(int(inside * 255 + 0.5))
    return bytes(pixels)


def chunk(kind, data):
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


def png(size, rgba):
    rows = b"".join(b"\x00" + rgba[y * size * 4 : (y + 1) * size * 4] for y in range(size))
    head = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", head)
        + chunk(b"IDAT", zlib.compress(rows, 9))
        + chunk(b"IEND", b"")
    )


def ico(images):
    entries, data = b"", b""
    offset = 6 + 16 * len(images)
    for size, image in images:
        side = 0 if size == 256 else size
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(image), offset + len(data))
        data += image
    return struct.pack("<HHH", 0, 1, len(images)) + entries + data


def literal(channel):
    packed = b""
    for start in range(0, len(channel), 128):
        part = channel[start : start + 128]
        packed += bytes([len(part) - 1]) + part
    return packed


def argb(rgba):
    return b"ARGB" + b"".join(literal(rgba[c::4]) for c in (3, 0, 1, 2))


def icns(entries):
    body = b"".join(kind + struct.pack(">I", len(data) + 8) + data for kind, data in entries)
    return b"icns" + struct.pack(">I", len(body) + 8) + body


def files():
    drawn = {}

    def image(size, plate):
        if (size, plate) not in drawn:
            drawn[(size, plate)] = draw(size, plate)
        return drawn[(size, plate)]

    def square(size):
        return png(size, image(size, "square"))

    def mac(size):
        return png(size, image(size, "mac"))

    return {
        "32x32.png": square(32),
        "128x128.png": square(128),
        "128x128@2x.png": square(256),
        "icon.png": square(512),
        "icon.ico": ico([(size, square(size)) for size in (16, 24, 32, 48, 64, 256)]),
        "icon.icns": icns(
            [
                (b"ic04", argb(image(16, "mac"))),
                (b"ic05", argb(image(32, "mac"))),
                (b"ic11", mac(32)),
                (b"ic12", mac(64)),
                (b"ic07", mac(128)),
                (b"ic13", mac(256)),
                (b"ic08", mac(256)),
                (b"ic14", mac(512)),
                (b"ic09", mac(512)),
                (b"ic10", mac(1024)),
            ]
        ),
    }


def main():
    made = files()
    if sys.argv[1:] in (["--check"], ["--twice"]):
        if files() != made:
            sys.exit("two runs gave different icons")
        if sys.argv[1] == "--twice":
            print("two runs gave the same icons")
            return
        stale = [name for name, data in made.items() if (ICONS / name).read_bytes() != data]
        if stale:
            sys.exit("not up to date, run icon.py: " + ", ".join(stale))
        print("the icons are up to date")
        return
    for name, data in made.items():
        (ICONS / name).write_bytes(data)
        print(name, len(data))


if __name__ == "__main__":
    main()
