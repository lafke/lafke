#!/bin/sh
# Compatibility entry point used by the workspace and older callers.
set -eu
root=$(CDPATH='' cd "$(dirname "$0")" && pwd)
exec go run "$root/package/main.go" "$@"
