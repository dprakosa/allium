#!/usr/bin/env bash
# The supervised workflow in one command: a fresh demo repository, `allium serve`, and examples/supervisor.py as a
# remote participant that may grant PyPI access but not apply. Your ~/.config/allium is not touched; a temporary
# configuration names the supervisor.
#
#   examples/demo/supervised.sh [DIR]                          (default DIR: ./allium-demo)
#   MODEL=gemma-4-26b-a4b-it examples/demo/supervised.sh       the worker's model; needs that provider's key
set -euo pipefail
set -m                      # job control: `allium serve` runs as its own job, so it can be stopped with SIGINT

here=$(cd "$(dirname "$0")" && pwd)
dest=${1:-allium-demo}
port=${PORT:-8765}
task=${TASK:-"The tests fail. Make them pass (run them with pytest)."}
allium=${ALLIUM:-$(command -v allium)}
python=${PYTHON:-$(dirname "$(readlink -f "$allium")")/python}       # the Python that runs allium has ConnectOnion
[ -x "$python" ] || python=python3

"$here/setup.sh" "$dest" >/dev/null
shown=$dest
dest=$(cd "$dest" && pwd)
tmp=$(mktemp -d)
stop_serving() { kill -INT %1 2>/dev/null && wait %1 2>/dev/null || true; }
trap 'stop_serving; rm -rf "$tmp"' EXIT

addr=$("$python" "$here/../supervisor.py" --keys "$tmp/supervisor-keys" --show-address)
mkdir -p "$tmp/config/allium"
cat > "$tmp/config/allium/config.toml" <<EOF
[participants.supervisor]
address = "$addr"
may_grant = ["net:pypi.org", "net:files.pythonhosted.org"]     # no "apply"
scope = "session"
EOF

[ -t 1 ] && export FORCE_COLOR=1          # keep colours through the pipes below when shown on a terminal
echo "demo repository: $shown"
XDG_CONFIG_HOME="$tmp/config" PYTHONUNBUFFERED=1 "$allium" serve -C "$dest" --port "$port" ${MODEL:+--model "$MODEL"} \
    </dev/null 2>&1 | tee -i "$tmp/serve.log" | sed -u 's/^/allium     │ /' &
for _ in $(seq 100); do
    host=$(grep -oE '0x[0-9a-f]{64}' "$tmp/serve.log" 2>/dev/null | head -1) && [ -n "$host" ] && break
    sleep 0.3
done
[ -n "${host:-}" ] || { echo "allium serve did not start" >&2; exit 1; }

PYTHONUNBUFFERED=1 "$python" "$here/../supervisor.py" --keys "$tmp/supervisor-keys" --allium "$host" --port "$port" "$task" 2>&1 \
    | sed -u 's/^/supervisor │ /'
stop_serving
sleep 0.5

cat <<EOF

The supervisor approved PyPI within its grant and could not apply. The change is staged; review and apply it:

  cd $shown && allium diff
EOF
