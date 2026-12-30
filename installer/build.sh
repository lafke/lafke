#!/bin/sh
# Assembles the static site served at lafke.sh.
set -eu
cd "$(dirname "$0")"
rm -rf dist
mkdir dist
cp ../scripts/install.sh dist/install
cp ../scripts/install.sh dist/install.sh
cp ../scripts/install.ps1 dist/install.ps1
cp _headers _redirects dist/
