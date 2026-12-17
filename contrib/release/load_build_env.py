#!/usr/bin/env python3
"""Validate contrib/release/build.env and export its settings.

  load_build_env.py [--file PATH] --github-env   append to $GITHUB_ENV
  load_build_env.py [--file PATH] --shell        print `export K=V` lines
  load_build_env.py [--file PATH] --check        validate only

The file is the single source of truth for the build settings CI compiles
into COINCUBE Desktop. Validation is strict because every value ships inside
public binaries: only known keys, each exactly once, and an API URL that is a
plain https:// address with no credentials, query or fragment.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import sys
from urllib.parse import urlsplit

DEFAULT_FILE = Path(__file__).with_name("build.env")
KEYS = ("COINCUBE_API_URL", "COINCUBE_ENABLE_PASSKEY", "COINCUBE_PASSKEY_RP_ID")
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class BuildEnvError(ValueError):
    pass


def parse(text):
    """Return the settings in `text` as a dict, or raise BuildEnvError."""
    settings = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise BuildEnvError(f"line {number}: expected KEY=VALUE")
        if key not in KEYS:
            raise BuildEnvError(f"line {number}: unknown key {key!r}")
        if key in settings:
            raise BuildEnvError(f"line {number}: {key} is set twice")
        if not value or any(c.isspace() or c in "\"'`$\\" for c in value):
            raise BuildEnvError(f"line {number}: {key} must be a non-empty value with no quotes, spaces or shell characters")
        settings[key] = value
    missing = [key for key in KEYS if key not in settings]
    if missing:
        raise BuildEnvError(f"missing {', '.join(missing)}")
    validate(settings)
    return settings


def validate(settings):
    try:
        url = urlsplit(settings["COINCUBE_API_URL"])
        url.port  # raises ValueError on a malformed port
    except ValueError as e:
        raise BuildEnvError(f"COINCUBE_API_URL is not a valid URL: {e}") from None
    if url.scheme != "https" or not url.hostname:
        raise BuildEnvError("COINCUBE_API_URL must be an https:// URL")
    if url.username is not None or url.password is not None or "@" in url.netloc:
        raise BuildEnvError("COINCUBE_API_URL must not carry credentials")
    if url.query or url.fragment or "?" in settings["COINCUBE_API_URL"] or "#" in settings["COINCUBE_API_URL"]:
        raise BuildEnvError("COINCUBE_API_URL must not carry a query or fragment")
    if settings["COINCUBE_ENABLE_PASSKEY"] not in ("0", "1"):
        raise BuildEnvError("COINCUBE_ENABLE_PASSKEY must be 0 or 1")
    if not HOSTNAME.match(settings["COINCUBE_PASSKEY_RP_ID"]):
        raise BuildEnvError("COINCUBE_PASSKEY_RP_ID must be a bare lowercase domain")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--file", type=Path, default=DEFAULT_FILE)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--github-env", action="store_true")
    mode.add_argument("--shell", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    try:
        settings = parse(args.file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, BuildEnvError) as e:
        print(f"{args.file}: {e}", file=sys.stderr)
        return 1

    if args.github_env:
        target = os.environ.get("GITHUB_ENV")
        if not target:
            print("--github-env needs GITHUB_ENV", file=sys.stderr)
            return 1
        with open(target, "a", encoding="utf-8", newline="\n") as env:
            for key, value in settings.items():
                env.write(f"{key}={value}\n")
    elif args.shell:
        for key, value in settings.items():
            print(f"export {key}={shlex.quote(value)}")
    for key, value in settings.items():
        print(f"{key}={value}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
