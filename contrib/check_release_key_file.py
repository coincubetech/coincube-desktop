#!/usr/bin/env python3
"""Check the Breez API key file in a Linux release tarball.

  check_release_key_file.py <tarball> <stage-directory>

The expected key is read from BREEZ_API_KEY and is never printed. The check
fails unless <stage-directory>/breez-api-key is a regular file whose trimmed
content is non-empty and equals the key, and no other member of the tarball
contains the key. The debug placeholder DUMMY_BREEZ_API_KEY (what
releases.yml sets on a manual run) is refused: a tarball holding it would pass every other
check and ship a Spark wallet that cannot authenticate. A tarball without the file ships a Spark wallet that reports
"not configured" (docs/SPARK_WALLET.md#breez-api-key), and a binary that
contains the key cannot be reproduced without it.
"""
import os
import sys
import tarfile

KEY_FILE = "breez-api-key"
PLACEHOLDER = "DUMMY_BREEZ_API_KEY"
CHUNK = 1 << 20


def contains(stream, needle):
    """True if `needle` occurs in the binary `stream`, read in chunks."""
    tail = b""
    while True:
        block = stream.read(CHUNK)
        if not block:
            return False
        if needle in tail + block:
            return True
        tail = (tail + block)[-(len(needle) - 1):] if len(needle) > 1 else b""


def check(tarball, stage, key):
    """Return a list of problems; empty means the tarball passes."""
    key = key.strip()
    if not key:
        return ["BREEZ_API_KEY is empty, so there is nothing to check the key file against"]
    if key == PLACEHOLDER:
        return [f"BREEZ_API_KEY is the debug placeholder {PLACEHOLDER}, not a real key"]
    needle = key.encode()
    problems = []
    key_member = f"{stage}/{KEY_FILE}"
    found = False
    with tarfile.open(tarball, "r:gz") as archive:
        for member in archive.getmembers():
            if member.name == key_member:
                found = True
                if not member.isfile():
                    problems.append(f"{key_member} is not a regular file")
                    continue
                content = archive.extractfile(member).read().decode("utf-8", "replace").strip()
                if not content:
                    problems.append(f"{key_member} is empty")
                elif content != key:
                    problems.append(f"{key_member} does not hold BREEZ_API_KEY")
                continue
            if member.isfile():
                with archive.extractfile(member) as stream:
                    if contains(stream, needle):
                        problems.append(f"{member.name} contains the Breez API key")
    if not found:
        problems.insert(0, f"{key_member} is missing from {tarball}")
    return problems


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    problems = check(sys.argv[1], sys.argv[2], os.environ.get("BREEZ_API_KEY", ""))
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"{sys.argv[2]}/{KEY_FILE} present and non-empty; no other file contains the key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
