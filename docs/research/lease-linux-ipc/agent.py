"""Stand-in lease agent for the logout tests, stdlib only.

    python3 agent.py NAME LOGDIR

Binds $XDG_RUNTIME_DIR/cred-NAME/agent.sock (directory 0700), then every
0.5 s checks that the directory still exists with the inode it was created
with. It appends a line to LOGDIR/NAME.log on start, every 5 s (heartbeat),
on SIGTERM/SIGHUP, and when it notices the directory is gone or replaced.
With WATCH=0 in the environment it does not exit on noticing; it keeps
running so that only an outside kill can stop it (the survival probe).
"""

import os
import signal
import socket
import sys
import time

name, logdir = sys.argv[1], sys.argv[2]
logpath = os.path.join(logdir, f"{name}.log")
watch = os.environ.get("WATCH", "1") != "0"


def log(msg):
    with open(logpath, "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {name} pid={os.getpid()} {msg}\n")


def on_signal(signum, _frame):
    log(f"got signal {signal.Signals(signum).name}")
    sys.exit(128 + signum)


signal.signal(signal.SIGTERM, on_signal)
signal.signal(signal.SIGHUP, on_signal)

runtime = os.environ.get("XDG_RUNTIME_DIR", "")
d = os.path.join(runtime, f"cred-{name}")
os.makedirs(d, mode=0o700, exist_ok=True)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
path = os.path.join(d, "agent.sock")
if os.path.exists(path):
    os.unlink(path)
sock.bind(path)
sock.listen(1)
ino = os.stat(d).st_ino
with open(f"/proc/{os.getpid()}/cgroup") as f:
    cg = f.read().strip()
log(f"start sid={os.getsid(0)} ppid={os.getppid()} cgroup={cg} sock={path} ino={ino}")

noticed = False
last_beat = time.monotonic()
while True:
    time.sleep(0.5)
    if not noticed:
        try:
            gone = os.stat(d).st_ino != ino
        except FileNotFoundError:
            gone = True
        if gone:
            noticed = True
            log(f"NOTICED {d} gone; runtime dir exists={os.path.isdir(runtime)}")
            if watch:
                log("exiting because socket directory is gone")
                sys.exit(0)
    if time.monotonic() - last_beat >= 5:
        last_beat = time.monotonic()
        log("alive")
