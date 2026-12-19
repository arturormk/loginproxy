"""Turns the output of reference.cpp into golden.txt:

    ./reference | python3 -I summarize.py > golden.txt

Each case becomes one line: name, input length, version, error correction
level, mask and the SHA-256 of its grid rows joined by newlines. The grid of
the otpauth case is kept in full, so that a failure can be inspected.
"""
import hashlib
import sys

cases, cur = [], None
for line in sys.stdin.read().splitlines():
    if line.startswith("case "):
        cur = [line.split()[1:], []]
        cases.append(cur)
    else:
        cur[1].append(line)
for head, rows in cases:
    digest = hashlib.sha256("\n".join(rows).encode()).hexdigest()
    print(" ".join(head + [digest]))
    if head[0] == "otpauth":
        for r in rows:
            print("  " + r)
