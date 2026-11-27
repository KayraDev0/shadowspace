#!/usr/bin/env bash
# Runs the API, the worker and the frontend, and makes sure none of them outlives this script.
#
# Each service gets its own session, hence its own process group that also holds everything
# it spawns. The terminal signals only this script, which then stops those groups: first
# with SIGTERM, after a grace period with SIGKILL. A worker can ignore SIGTERM: once ARQ
# has stopped its event loop, a still busy thread keeps the process alive and deaf to it.
#
# Needs `setsid` (util-linux, so Linux and WSL).

set -u

readonly GRACE_S="${DEV_STOP_GRACE_S:-5}"
# Anchored to the start of the command line, so that only processes running ARQ count and
# not a shell, `grep` or `watch` that merely mentions it. Covers `arq ...`, `uv run arq ...`
# and `python [-m] .../arq ...`.
readonly WORKER_PATTERN='^(uv run |[^ ]*python[0-9.]* (-m )?)?([^ ]*/)?arq app\.worker'

cd "$(dirname "$0")/.." || exit 1

command -v setsid >/dev/null || {
    echo "dev: 'setsid' is required (package util-linux)." >&2
    exit 1
}

# A second worker takes jobs from the same queue, possibly with outdated code. Stopping it
# is left to the user: it may be one they started on purpose.
if others="$(pgrep -af "$WORKER_PATTERN")"; then
    {
        echo "dev: an ARQ worker is already running, so nothing was started:"
        echo "$others"
        echo "Run exactly one worker. Stop these first: kill <pid>; if a process is still"
        echo "there after a few seconds: kill -9 <pid>."
    } >&2
    exit 1
fi

(cd backend && uv run alembic upgrade head) || exit 1

groups=()

start() {
    local directory="$1"
    shift
    # In a session of its own a service has no terminal to read from.
    (cd "$directory" && exec setsid "$@" </dev/null) &
    groups+=("$!")
}

alive() {
    kill -0 -- "-$1" 2>/dev/null
}

any_alive() {
    local group
    for group in "${groups[@]}"; do
        alive "$group" && return 0
    done
    return 1
}

stop_all() {
    local status=$?
    # A second Ctrl+C must not interrupt the clean-up.
    trap '' INT TERM HUP
    trap - EXIT
    local group
    for group in "${groups[@]}"; do
        kill -TERM -- "-$group" 2>/dev/null
    done
    local deadline=$((SECONDS + GRACE_S))
    while any_alive && ((SECONDS < deadline)); do
        sleep 0.2
    done
    for group in "${groups[@]}"; do
        if alive "$group"; then
            echo "dev: process group $group ignored SIGTERM for ${GRACE_S}s, killing it." >&2
            kill -KILL -- "-$group" 2>/dev/null
        fi
    done
    wait 2>/dev/null
    exit "$status"
}

trap stop_all EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Closing the terminal must stop everything too.
trap 'exit 129' HUP

start backend uv run uvicorn app.main:app --reload --timeout-graceful-shutdown 3 --port 8000
start backend uv run arq app.worker.WorkerSettings
start frontend npm run dev

wait
