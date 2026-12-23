"""Finds comments in the Rust code.

    python3 scripts/comments.py

The code has no comments. Documentation (`///`, `//!`, `/** */`, `/*! */`) is not
a comment. One kind of comment is allowed: a block at a workaround for a defect of
a dependency, which links the issue of that defect.

The script reads each Rust file that git tracks. It prints the file and the line of
each comment that is not allowed and ends with the status 1.
"""

import re
import subprocess
import sys

ISSUE = re.compile(r"https?://\S+/issues/\d+")


def comments(text):
    found = []
    line, i, n = 1, 0, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            body = text[i:end]
            doc = body.startswith("//!") or (body.startswith("///") and not body.startswith("////"))
            if not doc:
                found.append((line, body))
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            body = text[i:end]
            doc = body.startswith("/*!") or (body.startswith("/**") and not body.startswith("/***"))
            if not doc:
                found.append((line, body.split("\n")[0]))
            line += body.count("\n")
            i = end
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                if i < n and text[i] == "\n":
                    line += 1
                i += 1
            i += 1
        elif c == "r" and re.match(r'r#*"', text[i:i + 40]) and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")):
            hashes = len(re.match(r"r(#*)", text[i:i + 40]).group(1))
            close = '"' + "#" * hashes
            end = text.find(close, i + hashes + 2)
            end = n if end < 0 else end + len(close)
            line += text.count("\n", i, end)
            i = end
        elif c == "'":
            literal = re.match(r"'(\\.[^']*|[^\\'\n])'", text[i:i + 12])
            i += len(literal.group(0)) if literal else 1
        else:
            i += 1
    return found


def blocks(found):
    block = []
    for line, body in found:
        if block and line != block[-1][0] + 1:
            yield block
            block = []
        block.append((line, body))
    if block:
        yield block


def main():
    files = subprocess.run(
        ["git", "ls-files", "*.rs"], capture_output=True, text=True, check=True
    ).stdout.split()
    bad = 0
    for path in files:
        with open(path, encoding="utf-8") as file:
            text = file.read()
        for block in blocks(comments(text)):
            if any(ISSUE.search(body) for _, body in block):
                continue
            for line, body in block:
                print(f"{path}:{line}: a comment that links no issue of a dependency: {body.strip()}")
                bad += 1
    if bad:
        print(f"error: {bad} comment lines. The code has no comments: CONTRIBUTING.md, \"Coding standard\".")
        return 1
    print(f"ok: no comment in {len(files)} Rust files, but the workarounds that link an issue")
    return 0


if __name__ == "__main__":
    sys.exit(main())
