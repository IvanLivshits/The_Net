"""Finds Rust files with too many lines of code.

    python3 scripts/file_size.py

A file has at most 800 lines of code without tests. A line of code is a line that
is not blank and not a comment, and documentation is a comment. A test file
(`*_tests.rs`, `tests.rs`, `testing.rs`, a file under a `tests` folder) has no
line of code, and neither has an item under `#[cfg(test)]`.

The files of EXCEPTIONS are longer today. The script fails for each other file
over the limit, and for a file of EXCEPTIONS that is no longer over it: remove
that file from the list then.

The script reads each Rust file that git tracks. It prints the file and the line
where the limit is passed and ends with the status 1.
"""

import re
import subprocess
import sys

LIMIT = 800
EXCEPTIONS = {
    "crates/net-core/src/pair.rs",
    "crates/net-core/src/root_store.rs",
}


def is_test_file(path):
    name = path.rsplit("/", 1)[-1]
    return (
        name.endswith("_tests.rs")
        or name in ("tests.rs", "testing.rs")
        or "/tests/" in path
    )


def code_lines(text):
    numbers = []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped == "#[cfg(test)]":
            i += 1
            depth, opened = 0, False
            while i < len(lines):
                item = lines[i]
                depth += item.count("{") - item.count("}")
                opened = opened or "{" in item
                i += 1
                if (opened and depth <= 0) or (not opened and item.rstrip().endswith(";")):
                    break
            continue
        if stripped and not stripped.startswith("//"):
            numbers.append(i + 1)
        i += 1
    return numbers


def main():
    files = subprocess.run(
        ["git", "ls-files", "*.rs"], capture_output=True, text=True, check=True
    ).stdout.split()
    bad = 0
    for path in sorted(EXCEPTIONS - set(files)):
        print(f"{path}: the file is in EXCEPTIONS of scripts/file_size.py and does not exist: remove it from the list")
        bad += 1
    for path in files:
        if is_test_file(path):
            continue
        with open(path, encoding="utf-8") as file:
            numbers = code_lines(file.read())
        count = len(numbers)
        if path in EXCEPTIONS:
            if count <= LIMIT:
                print(f"{path}:1: {count} lines of code, which is in the limit of {LIMIT}: remove the file from EXCEPTIONS of scripts/file_size.py")
                bad += 1
        elif count > LIMIT:
            print(f"{path}:{numbers[LIMIT]}: {count} lines of code without tests, and the limit is {LIMIT}: split the file")
            bad += 1
    if bad:
        print(f"error: {bad} files. CONTRIBUTING.md, \"Coding standard\".")
        return 1
    print(f"ok: no Rust file has more than {LIMIT} lines of code without tests, but the {len(EXCEPTIONS)} listed files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
