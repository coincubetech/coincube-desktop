#!/usr/bin/env python3
"""Check the MCP adapter contained in a release tarball."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tarball")
    parser.add_argument("member")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="release-smoke-") as directory:
        with tarfile.open(args.tarball, "r:gz") as archive:
            try:
                member = archive.getmember(args.member)
            except KeyError:
                print(f"Missing archive member: {args.member}", file=sys.stderr)
                return 1
            if not member.isfile():
                print(f"Archive member is not a file: {args.member}", file=sys.stderr)
                return 1
            binary = Path(directory) / "coincube-mcp"
            with archive.extractfile(member) as source, binary.open("wb") as target:
                shutil.copyfileobj(source, target)
            binary.chmod(member.mode & 0o777)

        checker = Path(__file__).with_name("check_mcp_binary.py")
        # Inherit the checker's streams. A failed release needs its traceback.
        # The checker does not reprint adapter stderr, where a credential can appear.
        result = subprocess.run(
            [sys.executable, str(checker), str(binary)],
        )
        if result.returncode:
            print("Packaged MCP adapter check failed", file=sys.stderr)
            return 1
        print("Packaged MCP adapter check passed")
        return 0


if __name__ == "__main__":
    sys.exit(main())
