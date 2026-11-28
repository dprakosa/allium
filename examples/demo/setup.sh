#!/bin/sh
# Create the demo repository at DIR (default: ./allium-demo).
set -eu
dest=${1:-allium-demo}
[ -e "$dest" ] && { echo "$dest already exists" >&2; exit 1; }
cp -r "$(dirname "$0")/project" "$dest"
cd "$dest"
git init -q
git add -A
git -c user.name=demo -c user.email=demo@example.com commit -qm "slug: initial version"
echo "demo repository ready: $(pwd)"
