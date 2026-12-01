#!/bin/bash
# Root driver for the logout tests. Creates a throwaway user, runs each
# scenario in a fresh logind session of that user, observes from outside
# (root, not in that session), and cleans up. Prints every command it runs.
#
#   sudo bash run.sh            # all scenarios, then deletes the user
#   KEEP_USER=1 sudo bash run.sh
#
# Scenarios:
#   exit       session ends by its last process exiting, linger off
#   terminate  session ended by `loginctl terminate-session`, linger off
#   linger     linger on, session ends by exit; then linger turned off again
set -u
U=${TEST_USER:-credleasetest}
here=$(dirname "$(readlink -f "$0")")
base=/var/tmp/cred-lease-test
run() { echo "+ $*"; "$@"; echo "  [rc=$?]"; }

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }

echo "=== host"
run cat /etc/os-release
run uname -r
run systemctl --version
run python3 -V
echo "+ ps -p 1 -o pid,comm"; ps -p 1 -o pid,comm
run systemd-analyze cat-config systemd/logind.conf
for p in KillUserProcesses KillOnlyUsers KillExcludeUsers UserStopDelayUSec; do
    run busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager "$p"
done
run grep -rn pam_systemd /etc/pam.d/

echo "=== setup"
if ! id "$U" >/dev/null 2>&1; then run useradd -m -s /bin/bash "$U"; fi
UID_=$(id -u "$U")
run loginctl show-user "$U" -p Linger 2>/dev/null || echo "  (no user record yet, i.e. not logged in, linger off)"
rm -rf "$base"; install -d -o "$U" -m 0755 "$base" "$base/bin"
install -o "$U" -m 0644 "$here/agent.py" "$here/session.sh" "$here/peercred.py" "$base/bin/"

alive() { # name -> "alive (cgroup)" or "dead"
    local pid; pid=$(cat "$1/$2.pid" 2>/dev/null)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        echo "$2 pid=$pid ALIVE cgroup=$(cut -d: -f3 /proc/$pid/cgroup)"
    else
        echo "$2 pid=${pid:-?} DEAD"
    fi
}

observe() { # logdir label
    echo "--- observe: $2 ($(date +%T))"
    for n in setsid-survivor setsid-watcher unit; do alive "$1" "$n"; done
    echo "+ loginctl list-sessions"; loginctl list-sessions --no-legend | grep -E "\b$U\b" || echo "  (no sessions for $U)"
    echo "+ loginctl show-user $U -p State -p Linger -p Sessions"; loginctl show-user "$U" -p State -p Linger -p Sessions 2>&1
    echo "+ systemctl is-active user@$UID_.service user-runtime-dir@$UID_.service"
    systemctl is-active "user@$UID_.service" "user-runtime-dir@$UID_.service"
    echo "+ ls -la /run/user/$UID_"; ls -la "/run/user/$UID_" 2>&1
}

start_session() { # logdir hold only_unit -> runs in background, sets SPID
    # The runner is a transient system service, so it is in no session and
    # pam_systemd opens a fresh one. With TTY=1 (default) `script` gives the
    # session a pty, which makes it Type=tty, Class=user like an ssh login;
    # TTY=0 is how run 1 was made (Class=background).
    local inner="HOLD=$2 ONLY_UNIT=$3 bash $base/bin/session.sh $1"
    if [ "${TTY:-1}" = 1 ]; then
        systemd-run --quiet --pipe --wait --collect --unit="cred-lease-login-$RANDOM" \
            script -qec "runuser -l $U -c '$inner'" /dev/null < /dev/null > "$1/session.out" 2>&1 &
    else
        systemd-run --quiet --pipe --wait --collect --unit="cred-lease-login-$RANDOM" \
            runuser -l "$U" -c "$inner" > "$1/session.out" 2>&1 &
    fi
    SPID=$!
}

kill_leftovers() {
    echo "--- cleanup"
    systemctl --user -M "$U@" stop cred-lease-test 2>/dev/null
    pkill -u "$U" -f "$base/bin/agent.py" && echo "killed leftover agent.py processes" || echo "no leftover agent.py processes"
    sleep 1
}

scenario() { # name hold mode [only_unit]
    local name=$1 hold=$2 mode=$3 only=${4:-} log=$base/$1
    install -d -o "$U" -m 0755 "$log"
    echo; echo "=================== scenario: $name ($(date +%T)) mode=$mode only_unit=${only:-no} tty=${TTY:-1}"
    start_session "$log" "$hold" "$only"
    local sid=""
    for _ in $(seq 40); do
        sid=$(loginctl list-sessions --no-legend | awk -v u="$U" '$3==u {print $1}' | tail -1)
        [ -n "$sid" ] && [ -s "$log/unit.pid" ] && break; sleep 0.5
    done
    echo "session id: ${sid:-NONE}"
    [ -n "$sid" ] && { echo "+ loginctl show-session $sid"; loginctl show-session "$sid" -p Id -p Name -p Service -p Type -p Class -p Scope -p Leader -p State; }
    observe "$log" "inside session, before logout"
    if [ "$mode" = terminate ]; then run loginctl terminate-session "$sid"; fi
    wait "$SPID"; echo "session runner exited rc=$?"
    echo "+ cat session.out"; sed 's/^/  | /' "$log/session.out"
    sleep 3;  observe "$log" "+3 s after logout"
    sleep 15; observe "$log" "+18 s after logout (UserStopDelaySec=10s elapsed)"
    if [ "$mode" = exit ] && [ -z "$only" ]; then
        sleep 42; observe "$log" "+60 s after logout"
        echo "--- root now kills only the two setsid agents (the session's leftovers)"
        for n in setsid-survivor setsid-watcher; do run kill "$(cat "$log/$n.pid")"; done
        sleep 3;  observe "$log" "+3 s after the setsid agents are gone"
        sleep 15; observe "$log" "+18 s after the setsid agents are gone"
    fi
    echo "+ agent logs"; cat "$log"/*.log | sort | sed 's/^/  | /'
}

echo "=== peercred (in a login session of $U)"
systemd-run --quiet --pipe --wait --collect runuser -l "$U" -c "python3 $base/bin/peercred.py"
echo "=== cross-user: uid nobody tries to reach $U's socket"
log=$base/peercred-cross; install -d -o "$U" "$log"
systemd-run --quiet --pipe --wait --collect runuser -l "$U" -c \
    "SERVE_SECONDS=6 python3 $base/bin/peercred.py serve" > "$log/serve.out" 2>&1 &
sleep 3
run setpriv --reuid=nobody --regid=nogroup --clear-groups python3 "$base/bin/peercred.py" connect "/run/user/$UID_/cred-peercred/agent.sock"
run setpriv --reuid=nobody --regid=nogroup --clear-groups ls -ld "/run/user/$UID_"
wait; cat "$log/serve.out"
sleep 12

scenario exit-unit-only 3 exit 1
kill_leftovers
sleep 12
scenario exit 3 exit
kill_leftovers
sleep 12
scenario terminate 120 terminate
kill_leftovers
sleep 12

echo; echo "=== linger on"
run loginctl enable-linger "$U"
sleep 2
scenario linger 3 exit 1
echo; echo "=== linger off again ($(date +%T))"
run loginctl disable-linger "$U"
sleep 3;  observe "$base/linger" "+3 s after disable-linger"
sleep 15; observe "$base/linger" "+18 s after disable-linger"
echo "+ agent logs"; cat "$base/linger"/*.log | sort | sed 's/^/  | /'
kill_leftovers
run loginctl show-user "$U" -p Linger 2>&1 || true
echo "+ ls /var/lib/systemd/linger"; ls /var/lib/systemd/linger

if [ -z "${KEEP_USER:-}" ]; then
    echo "=== teardown"
    sleep 12
    run loginctl terminate-user "$U" 2>/dev/null
    run userdel -r "$U"
    run rm -rf "$base"
fi
echo "=== done $(date +%T)"
