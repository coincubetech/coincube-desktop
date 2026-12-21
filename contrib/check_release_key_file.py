#!/usr/bin/env python3
"""Check the Breez API key file in a release package.

  check_release_key_file.py <tarball> <stage-directory>
  check_release_key_file.py --dir <directory> <key-file-path>
  check_release_key_file.py --check-env

The first form checks a Linux release tarball, whose key file is
<stage-directory>/breez-api-key. The second checks an unpacked package: a
macOS bundle (key file Contents/Resources/breez-api-key) or an administrative
install of the Windows MSI (key file beside coincube.exe); <key-file-path> is
relative to <directory>. The third checks only that BREEZ_API_KEY is non-empty
and not the debug placeholder, for workflow preflight checks before building or
signing.

The expected key is read from BREEZ_API_KEY and is never printed. The check
fails unless the key file is a regular file whose trimmed content is
non-empty and equals the key, and no other file in the package contains the
key. The debug placeholder DUMMY_BREEZ_API_KEY is refused: a tarball holding it would pass
every other check and ship a Spark wallet that cannot authenticate. A tarball
without the file ships a Spark wallet that reports "not configured"
(docs/SPARK_WALLET.md#breez-api-key), and a binary that contains the key
cannot be reproduced without it.
"""
import errno
import os
import stat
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


def expected_key_problem(key):
    """A problem with the expected key itself, or None."""
    if not key:
        return "BREEZ_API_KEY is empty"
    if key == PLACEHOLDER:
        return f"BREEZ_API_KEY is the debug placeholder {PLACEHOLDER}, not a real key"
    return None


def key_file_problem(name, data, key):
    """A problem with the key file's content, or None."""
    content = data.decode("utf-8", "replace").lstrip("\ufeff").strip()
    if not content:
        return f"{name} is empty"
    if content != key:
        return f"{name} does not hold BREEZ_API_KEY"
    return None


def check(tarball, stage, key):
    """Return a list of problems; empty means the tarball passes."""
    key = key.strip()
    problem = expected_key_problem(key)
    if problem:
        return [problem]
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
                problem = key_file_problem(key_member, archive.extractfile(member).read(), key)
                if problem:
                    problems.append(problem)
                continue
            if member.isfile():
                with archive.extractfile(member) as stream:
                    if contains(stream, needle):
                        problems.append(f"{member.name} contains the Breez API key")
    if not found:
        problems.insert(0, f"{key_member} is missing from {tarball}")
    return problems


def check_dir(root, key_path, key):
    """Return a list of problems; empty means the unpacked package passes."""
    key = key.strip()
    problem = expected_key_problem(key)
    if problem:
        return [problem]
    needle = key.encode()
    if not os.path.isdir(root):
        return [f"{root} is not a directory"]
    root = os.path.realpath(root)
    key_file = os.path.normpath(os.path.join(root, key_path))
    # realpath also resolves a symlinked directory on the way to the key file.
    try:
        inside = os.path.commonpath([root, os.path.realpath(key_file)]) == root
    except ValueError:  # another drive on Windows
        inside = False
    if not inside:
        return [f"{key_path} is outside {root}"]
    problems = []

    def walk(directory, ancestors):
        with os.scandir(directory) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            path = entry.path
            try:
                st = entry.stat(follow_symlinks=True)
            except OSError as exc:
                if entry.is_symlink() and exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR):
                    continue
                raise
            if stat.S_ISDIR(st.st_mode):
                real_dir = os.path.normcase(os.path.realpath(path))
                if real_dir in ancestors:
                    continue
                walk(path, ancestors | {real_dir})
            elif stat.S_ISREG(st.st_mode):
                if os.path.normpath(path) == key_file:
                    continue
                with open(path, "rb") as stream:
                    if contains(stream, needle):
                        problems.append(f"{os.path.relpath(path, root)} contains the Breez API key")

    walk(root, {os.path.normcase(root)})
    if os.path.islink(key_file) or not os.path.isfile(key_file):
        problems.insert(0, f"{key_path} is missing from {root}, or is not a regular file")
    else:
        with open(key_file, "rb") as stream:
            problem = key_file_problem(key_path, stream.read(), key)
        if problem:
            problems.insert(0, problem)
    return problems


def main():
    args = sys.argv[1:]
    key = os.environ.get("BREEZ_API_KEY", "")
    if args == ["--check-env"]:
        problem = expected_key_problem(key.strip())
        if problem:
            print(f"::error::{problem}", file=sys.stderr)
            return 1
        print("BREEZ_API_KEY is set and not the debug placeholder")
        return 0
    if len(args) == 3 and args[0] == "--dir":
        problems = check_dir(args[1], args[2], key)
        where = os.path.join(args[1], args[2])
    elif len(args) == 2 and not args[0].startswith("-"):
        problems = check(args[0], args[1], key)
        where = f"{args[1]}/{KEY_FILE}"
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"{where} present and non-empty; no other file contains the key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
