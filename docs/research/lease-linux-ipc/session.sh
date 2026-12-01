#!/bin/bash
# Runs INSIDE the test user's login session. Starts three stand-in agents,
# prints the session facts, then waits $HOLD seconds and returns, which ends
# the session (unless the driver terminates it first).
#   setsid-survivor : start_new_session=True, WATCH=0 (only a kill stops it)
#   setsid-watcher  : start_new_session=True, exits when its socket dir goes
#   unit            : systemd-run --user --unit=cred-lease-test (WATCH=0)
# With ONLY_UNIT=1 the two setsid agents are not started.
set -u
here=$(dirname "$(readlink -f "$0")")
logdir=$1
HOLD=${HOLD:-3}
echo "== in session: id=$(id -u) XDG_SESSION_ID=${XDG_SESSION_ID:-unset} XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-unset}"
loginctl show-session "${XDG_SESSION_ID:-self}" -p Id -p Service -p Type -p Class -p Scope -p Remote -p State
cat /proc/self/cgroup
tty || true
[ -n "${ONLY_UNIT:-}" ] && echo "ONLY_UNIT set: no setsid agents in this session"
[ -z "${ONLY_UNIT:-}" ] && python3 - "$here" "$logdir" <<'PY'
import os, subprocess, sys
here, logdir = sys.argv[1], sys.argv[2]
for name, watch in (("setsid-survivor", "0"), ("setsid-watcher", "1")):
    p = subprocess.Popen([sys.executable, os.path.join(here, "agent.py"), name, logdir],
                         start_new_session=True, env={**os.environ, "WATCH": watch},
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open(os.path.join(logdir, f"{name}.pid"), "w") as f:
        f.write(str(p.pid))
    print(f"started {name} pid={p.pid}")
PY
systemd-run --user --unit=cred-lease-test --setenv=WATCH=0 --setenv=XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" \
    python3 "$here/agent.py" unit "$logdir"
sleep 1
systemctl --user show cred-lease-test -p MainPID -p ActiveState -p ControlGroup
systemctl --user show cred-lease-test -p MainPID --value > "$logdir/unit.pid"
ls -la "$XDG_RUNTIME_DIR"
sleep "$HOLD"
echo "== leaving session $XDG_SESSION_ID"
