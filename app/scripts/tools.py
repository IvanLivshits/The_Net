"""Compares the tools that the bundler downloaded with their pinned SHA-256.

    python3 tools.py <pins> <cache directory> [<AppImage>]

The pins are lines of `<sha256>  <name>`. A name is the path of a file under the
cache directory of the bundler, or `runtime-x86_64` for the runtime of the AppImage.

Each file under the cache directory must have a pin, and each pin must have its
file. The runtime is not in the cache directory: appimagetool downloads it and
writes it at the start of the AppImage. So the script reads it from the AppImage.
appimagetool also writes into four sections of the runtime. The script sets them
to zero, as they are in the downloaded file, and so gets the SHA-256 of that file.
"""

import hashlib
import struct
import sys
from pathlib import Path

RUNTIME = "runtime-x86_64"

WRITTEN_BY_APPIMAGETOOL = {
    ".digest_md5": "the MD5 digest of the finished AppImage",
    ".upd_info": "the update information of the AppImage",
    ".sha256_sig": "the signature of the AppImage",
    ".sig_key": "the public key of that signature",
}


class Refusal(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_pins(path):
    pins = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise Refusal(f"{path}, line {number}: not `<sha256>  <name>`")
        digest, name = parts[0].lower(), parts[1].strip()
        if name in pins:
            raise Refusal(f"{path}, line {number}: {name} has two pins")
        pins[name] = digest
    return pins


def runtime_of(appimage):
    data = appimage.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        raise Refusal(f"{appimage} does not start with a 64-bit little-endian ELF file")
    table = struct.unpack_from("<Q", data, 0x28)[0]
    entry, count, names_index = struct.unpack_from("<HHH", data, 0x3A)
    end = table + entry * count
    if entry < 64 or count == 0 or names_index >= count or end > len(data):
        raise Refusal(f"{appimage} has no section table of a runtime")
    runtime = bytearray(data[:end])

    def section(index):
        name, _, _, _, offset, size = struct.unpack_from("<IIQQQQ", runtime, table + index * entry)
        return name, offset, size

    _, names, names_size = section(names_index)
    found = set()
    for index in range(count):
        name_at, offset, size = section(index)
        start = names + name_at
        stop = runtime.find(b"\0", start, names + names_size)
        name = runtime[start:stop].decode("ascii", "replace")
        if name in WRITTEN_BY_APPIMAGETOOL:
            if offset + size > table:
                raise Refusal(f"{appimage}: the section {name} is outside the runtime")
            runtime[offset : offset + size] = bytes(size)
            found.add(name)
    missing = sorted(set(WRITTEN_BY_APPIMAGETOOL) - found)
    if missing:
        raise Refusal(f"{appimage}: the runtime has no section {', '.join(missing)}")
    return bytes(runtime)


def downloaded(cache, appimage):
    tools = {}
    if cache.is_dir():
        for file in sorted(cache.rglob("*")):
            if file.is_file():
                tools[file.relative_to(cache).as_posix()] = sha256(file.read_bytes())
    if appimage is not None:
        tools[RUNTIME] = sha256(runtime_of(appimage))
    return tools


def compare(pins, tools, pins_path):
    problems = []
    for name, digest in tools.items():
        if name not in pins:
            problems.append(
                f"{name} has no pin. Downloaded: {digest}. "
                f"If this tool is expected, add the line `{digest}  {name}` to {pins_path}."
            )
        elif pins[name] != digest:
            problems.append(
                f"{name} does not match its pin. Pinned: {pins[name]}. Downloaded: {digest}. "
                f"If the tool changed on purpose, put the new SHA-256 into {pins_path}."
            )
    for name, digest in pins.items():
        if name not in tools:
            problems.append(
                f"{name} is pinned ({digest}) and the build did not download it. "
                f"If the bundler uses it no more, remove its line from {pins_path}."
            )
    return problems


def main(arguments):
    if len(arguments) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    pins_path, cache = Path(arguments[0]), Path(arguments[1])
    appimage = Path(arguments[2]) if len(arguments) == 3 else None
    try:
        pins = read_pins(pins_path)
        tools = downloaded(cache, appimage)
    except (Refusal, OSError) as refusal:
        print(f"error: {refusal}", file=sys.stderr)
        return 1
    problems = compare(pins, tools, pins_path)
    for name in sorted(tools):
        mark = "ok  " if name in pins and pins[name] == tools[name] else "FAIL"
        print(f"{mark} {tools[name]}  {name}")
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
