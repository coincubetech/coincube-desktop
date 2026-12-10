#!/usr/bin/env bash
# Check the actual packaged executables, not just the bundle's declaration.
# The expected minimum is the second argument, 15.0 when omitted
# (15.0 Apple Silicon, 14.0 Intel).
set -euo pipefail

app="${1:?usage: check-deployment-target.sh path/to/COINCUBE.app [minimum]}"
minimum="${2:-15.0}"
declared=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$app/Contents/Info.plist")
if [ "$declared" != "$minimum" ]; then
    echo "bundle declares macOS $declared, expected $minimum" >&2
    exit 1
fi

for name in Coincube coincube-mcp coincube-spark-bridge; do
    binary="$app/Contents/MacOS/$name"
    actual=$(xcrun vtool -show-build "$binary" | awk '$1 == "minos" { print $2 }')
    if [ "$actual" != "$minimum" ]; then
        echo "$name targets macOS [$actual], expected $minimum" >&2
        exit 1
    fi
done
echo "Packaged GUI, MCP adapter and Spark bridge all target macOS $minimum"
