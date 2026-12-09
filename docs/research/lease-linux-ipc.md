# Lease agent IPC on Linux, measured

Research for [#24](https://github.com/mfic/cred/issues/24), part of the
leases map ([#14](https://github.com/mfic/cred/issues/14)). It checks the
Linux claims in [#16](https://github.com/mfic/cred/issues/16)
(`docs/research/lease-agent-ipc.md` on branch `research/lease-agent-ipc`),
which had been made from documentation and source only.

**Host: WSL2, not a real machine.** Every result below comes from the
workstation's WSL2 Ubuntu 24.04.4, with systemd as PID 1. No other Debian or
Ubuntu host was usable (see [Host](#host)). The logind results come from real
logind sessions of a throwaway user, but nobody logged in to WSL through sshd
or a console to create them. Read them as evidence about systemd 255 on
Ubuntu with its default logind settings, not as a measurement of a physical
Debian box.

**Re-run on a physical Arch host, 2026-12-09**, for
[#27](https://github.com/mfic/cred/issues/27): every verdict below held on a
physical Omarchy (Arch) machine with systemd 261, and the logout claims held
for **real sshd logins** too. See
[Run 3: a physical Arch host over sshd](#run-3-a-physical-arch-host-over-sshd).
Debian and Ubuntu on real hardware remain unmeasured.

## Verdicts

| # | Claim (#16) | Verdict on WSL2 Ubuntu 24.04.4, systemd 255.4-1ubuntu8.18 |
|---|---|---|
| 1 | `SO_PEERCRED` from Python's `socket` gives the caller's pid/uid/gid on an `AF_UNIX` socket in `$XDG_RUNTIME_DIR` | **Confirmed.** Works in both directions, with a plain socket and with `multiprocessing.connection` |
| 2 | A `setsid`-detached agent survives logout (`KillUserProcesses=no`) | **Confirmed when the session ends by exiting.** The agent was alive 60 s later, but the session stayed `closing` all that time. **Refuted for `loginctl terminate-session`**: the agent was dead at the +3 s check |
| 2a | Ubuntu builds `KillUserProcesses=no` | **Confirmed for this Ubuntu 24.04 host**: the effective value is `false` and the shipped config marks `no` as the compiled-in default. Debian not measured |
| 3 | A `systemd-run --user` agent dies at final logout | **Confirmed when the user's session ended with nothing left in it.** A leftover `setsid` process in the session kept the unit alive for at least 60 s |
| 3a | …and survives logout once `enable-linger` is on | **Confirmed** (run 2): the unit was alive 18 s after logout. `disable-linger` then stopped it within a second |
| 4 | `$XDG_RUNTIME_DIR` is removed at logout | **Confirmed.** It went about 10 s after the last session was removed, always after `user@.service` had stopped |
| 4a | …so an agent watching its socket directory can notice and exit | **Not observed.** The watcher never fired, because in every scenario tested it was dead, or it was itself keeping the directory alive. See [Claim 4](#claim-4-runtime-directory-removal-and-the-watcher) |

So #16's conclusion for the lifecycle holds: run the agent under
`systemd --user` and treat lingering as the exception. But there is a
condition the earlier research did not have. A `setsid` process left in the
session kept that session `closing`, and with it the user manager and the
agent, until root killed it. The `$XDG_RUNTIME_DIR` watcher never acted as an
exit mechanism in these tests.

## Host

**Candidates considered.** `wsl -l -v` lists `Ubuntu` (running, WSL2),
`docker-desktop`, `archlinux` and `ai-workspace`. `/etc/wsl.conf` in `Ubuntu`
has `[boot] systemd=true` (both in
[`host-facts.txt`](lease-linux-ipc/host-facts.txt)). Only `Ubuntu` is
Debian-family.

I also read the ssh client configs during the session; their contents are not
recorded here.

- `~/.ssh/config` lists hosts of three customer estates.
- `~/.ssh/1Password/config` adds a git endpoint (user `git`, no shell) and a
  Home Assistant host whose OS is not known to be Debian or Ubuntu.

I ran no ssh command against any of them, on purpose.

**The host used.** From `run2-transcript.txt`:

```
PRETTY_NAME="Ubuntu 24.04.4 LTS"          (VERSION_CODENAME=noble, ID_LIKE=debian)
6.18.58.1-microsoft-standard-WSL2
systemd 255 (255.4-1ubuntu8.18)
Python 3.12.3
    PID COMMAND
      1 systemd
```

`systemctl is-system-running` gives `running`, per `host-facts.txt`. That
file was collected after both runs.

**logind configuration.** `systemd-analyze cat-config systemd/logind.conf`
shows the shipped `/etc/systemd/logind.conf`. It says its entries "show the
compile time defaults", and every setting in it is commented out
(`#KillUserProcesses=no`, `#UserStopDelaySec=10`). There is one drop-in,
`/usr/lib/systemd/logind.conf.d/unattended-upgrades-logind-maxdelay.conf`,
and it sets only `InhibitDelayMaxSec=30`. The values logind reports at
runtime are these:

```
+ busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager KillUserProcesses
b false
KillOnlyUsers        as 0
KillExcludeUsers     as 0
UserStopDelayUSec    t 10000000
```

`pam_systemd` is in `/etc/pam.d/common-session` and `/etc/pam.d/runuser-l`.

### WSL caveats

- **The sessions were not real logins.**
  - The test user was `credleasetest` (uid 1001), created for the test. Each
    session came from `runuser -l`, inside a transient system service
    (`systemd-run --pipe --wait`).
  - In run 2, `script` gave each session a pty. logind recorded them as
    `Service=runuser-l`, `Type=tty`, `Class=user`, `Remote=no`. They were not
    sshd or `login` sessions.
  - Run 1 used no pty, and its sessions came out `Class=background`,
    `Type=unspecified`.
- **WSLg** adds `mnt-wslg-run-user-1001.mount` next to `run-user-1001.mount`,
  and `/run/user/1001` holds `wayland-0` symlinks into `/mnt/wslg`. The
  journal shows both mounts deactivating together.
- **Only the defaults were tested.** `KillUserProcesses` stayed `false`
  and `UserStopDelaySec` stayed 10 s throughout.
- **Not covered**: an sshd login, a graphical login, a real console, Debian,
  more than one session at a time, and what `wsl --shutdown` does (that stops
  the VM rather than logging out).
- **After the runs.** `host-facts.txt` shows the following:
  - The user's own account `quest` has `Linger=no`.
  - `/var/lib/systemd/linger` is empty.
  - `credleasetest`, its home directory, `/var/tmp/cred-lease-test` and
    `/run/user/1001` are all gone.

## Method

Scripts are in [`lease-linux-ipc/`](lease-linux-ipc/), stdlib Python 3 and
bash.

- `peercred.py` covers claim 1.
- `agent.py` is the stand-in agent.
  - It binds `$XDG_RUNTIME_DIR/cred-<name>/agent.sock`, in a directory with
    mode 0700, and checks the directory's inode every 0.5 s.
  - It logs its start, a heartbeat every 5 s, any signal it catches, and the
    moment it notices the directory is gone.
  - With `WATCH=0` it does not exit when it notices.
- `session.sh` runs inside the test user's session and starts three agents:
  - `setsid-survivor`: `start_new_session=True`, `WATCH=0`.
  - `setsid-watcher`: `start_new_session=True`, exits when it notices.
  - `systemd-run --user --unit=cred-lease-test`: `WATCH=0`.

  The script then returns, which ends the session. With `ONLY_UNIT=1` only
  the unit is started.
- `run.sh` is the root driver, and it prints every command it runs.
  - It creates the user and runs the scenarios.
  - It observes from outside the session at +3 s and +18 s with `kill -0`,
    `/proc/<pid>/cgroup`, `loginctl`, `systemctl is-active` and
    `ls /run/user/1001`.
  - It cleans up afterwards.

Evidence:

- [`run1-transcript.txt`](lease-linux-ipc/run1-transcript.txt) comes from the
  first revision of the scripts (commit `65e1784`). It has no pty, no
  unit-only scenario and no +60 s step, and its linger scenario included the
  `setsid` agents.
- [`run2-transcript.txt`](lease-linux-ipc/run2-transcript.txt) comes from the
  scripts as committed.
- [`run2-journal.txt`](lease-linux-ipc/run2-journal.txt) has the
  `journalctl -o short-precise` excerpts for run 2.
- [`host-facts.txt`](lease-linux-ipc/host-facts.txt) has the WSL
  configuration and the state after cleanup.

The runs were started from Git Bash as
`wsl.exe -d Ubuntu -u root -- bash /mnt/c/.../docs/research/lease-linux-ipc/run.sh`.

**A journal artefact.** The journal shows `Starting user@1001.service` at
15:57:55.68, just after the `exit` scenario's last check (header 15:57:55)
and with no session open. The likeliest cause is the cleanup step's
`systemctl --user -M credleasetest@ stop cred-lease-test`, but the journal
does not attribute the start, and the other cleanups have no excerpt. That
manager was stopped before session `c10` began: the journal shows a fresh
`Started user@1001.service` at 15:58:09.07, alongside `c10`.

## Claim 1: SO_PEERCRED

Run 2 shows the following (run 1 is the same apart from the pids):

```
python 3.12.3, SO_PEERCRED=17
[plain] dir mode=0o700 owner uid=1001
[plain] socket mode=0o755
[plain] server self          pid,uid,gid = (53090, 1001, 1001)
[plain] server reads client  pid,uid,gid = (53101, 1001, 1001)
[plain] client says it is    pid,uid,gid = (53101, 1001, 1001)
[plain] client reads server  pid,uid,gid = (53090, 1001, 1001)
[plain] fork() returned child pid       = 53101
[plain] MATCH = True
[mpc]   server reads client  pid,uid,gid = (53102, 1001, 1001)
[mpc]   client reads server  pid,uid,gid = (53090, 1001, 1001) (server is (53090, 1001, 1001))
[mpc]   MATCH = True
```

- `getsockopt(SOL_SOCKET, SO_PEERCRED, 12)`, unpacked as `3i`, gives the
  peer's pid, uid and gid. These match what the peer reports about itself,
  and the pid matches what `fork()` returned.
- The client can read the server's credentials the same way, which is the
  check against squatting that #16 relies on.
- With `multiprocessing.connection`,
  `socket.socket(fileno=os.dup(conn.fileno()))` gives a socket object to call
  `getsockopt` on. `Listener.close()` removed the socket file.
- **Cross-user.** While the test user held the socket open, `nobody` tried to
  connect to `/run/user/1001/cred-peercred/agent.sock` (via
  `setpriv --reuid=nobody`) and got
  `PermissionError: errno=13 Permission denied`.
  - `/run/user/1001` is `drwx------ credleasetest`, and the socket file is
    `0755`, so other users have no write permission on it either.
  - Either check alone gives `EACCES`, and this test does not separate them.

## Claim 2: setsid agent and logout

**Logout by exit, linger off.** These figures are from run 2, session `c9`.
Run 1, session `c3`, showed the same picture at +3 s and +18 s, and it has
no +60 s check.

```
--- observe: +60 s after logout (15:57:37)
setsid-survivor pid=53624 ALIVE cgroup=/user.slice/user-1001.slice/session-c9.scope
setsid-watcher pid=53625 ALIVE cgroup=/user.slice/user-1001.slice/session-c9.scope
unit pid=53627 ALIVE cgroup=/user.slice/user-1001.slice/user@1001.service/app.slice/cred-lease-test.service
c9 1001 credleasetest - pts/5 closing no  -
State=closing
Sessions=c9
user@1001.service active, user-runtime-dir@1001.service active
```

- The `setsid` agents survive. The agent log shows each with a new session id
  equal to its own pid, and with pid 1 as its parent.
- Their **cgroup is still `session-c9.scope`**.
- With `KillUserProcesses=false` (the only value tested), the session stayed
  `closing` while they lived: through the +3, +18 and +60 s checks in run 2,
  and through +18 s in run 1.

At 15:57:37, root killed only the two `setsid` agents:

```
15:57:37.370744 systemd[1]: session-c9.scope: Deactivated successfully.
15:57:37.371757 systemd-logind[178]: Removed session c9.
15:57:47.678591 systemd[1]: Stopping user@1001.service - User Manager for UID 1001...
15:57:47.684272 systemd[53583]: Stopped cred-lease-test.service ...
15:57:47.732649 systemd[1]: run-user-1001.mount: Deactivated successfully.
```

**`loginctl terminate-session`.** Run 2, session `c10`; run 1, session `c4`,
gave the same result.

```
15:58:10.479625 systemd[1]: Stopping session-c10.scope - Session c10 of User credleasetest...
15:58:12.482286 systemd[1]: session-c10.scope: Deactivated successfully.
agent log: 15:58:10 setsid-survivor pid=54336 got signal SIGHUP
           15:58:10 setsid-watcher pid=54337 got signal SIGHUP
--- observe: +3 s after logout
setsid-survivor pid=54336 DEAD
setsid-watcher pid=54337 DEAD
```

Terminating the session stopped its scope, and both `setsid` agents in it
were dead at the +3 s check. This was measured only with
`KillUserProcesses=false`. The agent logged SIGHUP. The log does not show
which signals systemd sent, or in what order.

## Claim 3: systemd-run --user and linger

**Unit only, logout by exit, linger off.** Run 2 only, session `c8`:

```
15:56:01.057950 systemd[1]: session-c8.scope: Deactivated successfully.
15:56:01.060888 systemd-logind[178]: Removed session c8.
15:56:11.204533 systemd[1]: Stopping user@1001.service - User Manager for UID 1001...
15:56:11.209662 systemd[53220]: cred-lease-test.service: Main process exited, code=exited, status=143/n/a
15:56:11.264914 systemd[1]: Stopped user@1001.service - User Manager for UID 1001.
15:56:11.275700 systemd[1]: run-user-1001.mount: Deactivated successfully.
agent log: 15:56:11 unit pid=53271 got signal SIGTERM
```

The user manager started stopping 10.1 s after the session was removed. The
gap was 10.3 s for `c9` and 10.4 s for `c10`. All three match the configured
`UserStopDelaySec=10s`, though the value was never varied to prove that this
setting is the cause.

**With leftovers.** In the `exit` scenario above, the unit was still alive at
+60 s while the `setsid` agents held session `c9` in `closing`. It stopped
10.3 s after they were killed.

**Linger on, unit only.** Run 2, session `c11`:

```
--- observe: +18 s after logout (15:59:08)
unit pid=54697 ALIVE cgroup=.../user@1001.service/app.slice/cred-lease-test.service
State=lingering
Sessions=
Linger=yes
user@1001.service active, user-runtime-dir@1001.service active; /run/user/1001 present
```

Then `loginctl disable-linger credleasetest`, issued at 15:59:08 (second
resolution):

```
15:59:08.384469 systemd[1]: Stopping user@1001.service - User Manager for UID 1001...
15:59:08.390769 systemd[54633]: cred-lease-test.service: Main process exited, code=exited, status=143/n/a
15:59:08.471987 systemd[1]: run-user-1001.mount: Deactivated successfully.
```

With linger on and no session left, the unit and the runtime directory stayed.
After `disable-linger`, the user manager began stopping within the same
second, with no 10 s wait, and took 80 ms to stop.

Run 1's linger scenario does not show this. It included the `setsid` agents,
so its session stayed `closing` and the unit stayed alive, both before and
after `disable-linger`.

At the end, `Linger=no` and `/var/lib/systemd/linger` was empty.

## Claim 4: runtime directory removal and the watcher

In every run 2 scenario, `/run/user/1001` was unmounted by the stop of
`user-runtime-dir@1001.service`. That always came **after**
`user@1001.service` had stopped: for `c8`, the unit exited at 15:56:11.2097
and the unmount followed at 15:56:11.2757, 66 ms later. That was about 10 s
after the last session was removed, or within the same second as
`disable-linger`.

No `NOTICED` line appears in any agent log, in either run. The tests never
created a case where the watcher could fire:

- **Logout by exit**: the watcher was in the session scope, the session stayed
  `closing`, and the directory stayed until root killed the watcher.
- **`terminate-session`**: the watcher was killed with the scope, about 12.5 s
  before the directory went.
- **A unit agent** gets SIGTERM when `user@.service` stops, and on this host
  that happened before the unmount.

So for the three ways of starting an agent tested here, no agent was alive to
see the directory go. These were not tested:

- a watcher outside both the session scope and `user@.service`, such as a
  system unit with `User=`;
- the cases #16 named as needing the watcher: no systemd, WSL without
  systemd, and `su` or `ssh` without `pam_systemd`.

The verdict on 4a is therefore "not observed", not "refuted".

## What this means for #19

- **Prefer a `systemd-run --user` unit to a `setsid` child of the CLI.**
  - A `setsid` agent survived logout here.
  - It also kept the session `closing` and the user manager running, so other
    `--user` units of that user stayed up too.
  - In run 2, this lasted until root killed the agent.
- **The unit does not end at logout if something else keeps the session
  `closing`.** Here that was a `setsid` process. Other kinds of leftover
  process (`nohup`, `tmux`) and other sessions were not tested; they are
  plausibly the same, but that is unverified. The lease expiry remains the
  backstop.
- **Linger keeps the agent alive with no login at all.** #19 still has to
  decide whether to refuse, warn or document.
  `loginctl show-user $USER -p Linger` is the check.
- **Under logind, do not count on the `$XDG_RUNTIME_DIR` watcher to end the
  agent.** Whether it helps on hosts without logind is untested.

## Run 3: a physical Arch host over sshd

For [#27](https://github.com/mfic/cred/issues/27), run on 2026-12-09.

**Host.** A physical laptop (`systemd-detect-virt` gives `none`) running
Omarchy 4.0.4, which is Arch-based (`ID_LIKE=arch`). Kernel
`7.2.5-3-omarchy`, **systemd 261 (`261.2-1-arch`)**, Python 3.14.7. The
shipped `logind.conf` has every setting commented out and shows
`#KillUserProcesses=no` and `#UserStopDelaySec=10`. Its two drop-ins set only
`HandlePowerKey` and `InhibitDelayMaxSec`. At runtime, `KillUserProcesses` is
`b false` and `UserStopDelayUSec` is `t 10000000`. `pam_systemd` comes in
through `system-login`, which `runuser-l` and sshd include.

**What was run.**

1. `run.sh` unchanged, except `--regid=nogroup` became `--regid=nobody`,
   because Arch has no `nogroup` group.
   [`arch-run1-transcript.txt`](lease-linux-ipc/arch-run1-transcript.txt).
2. [`run-terminate.sh`](lease-linux-ipc/run-terminate.sh) re-runs only the
   `terminate` scenario. In run 1 that scenario **measured nothing**; see
   [A driver bug on newer systemd](#a-driver-bug-on-newer-systemd).
   [`arch-terminate-transcript.txt`](lease-linux-ipc/arch-terminate-transcript.txt).
3. Two manual checks with **real sshd logins** of a second throwaway user,
   `credsshtest`, which had no other session. Each was a single
   `ssh -tt … '<cmds>; exit'` login, observed from a separate login as
   another user. [`arch-ssh-checks.txt`](lease-linux-ipc/arch-ssh-checks.txt).

Both throwaway users, their homes and `/var/tmp/cred-lease-test` were deleted
afterwards, and `/var/lib/systemd/linger` was left empty.

**Verdicts.**

| # | Claim | Arch, systemd 261, `runuser-l` sessions | Arch, real sshd login |
|---|---|---|---|
| 1 | `SO_PEERCRED` both ways; `nobody` refused | **Confirmed.** `MATCH = True` twice, `errno=13` for `nobody` | — |
| 2 | A `setsid` agent survives logout by exit | **Confirmed.** Alive at +60 s, session `closing` | **Confirmed** (B). Alive at +63 s, session 37 `closing`, cgroup `session-37.scope` |
| 2 | …but dies at `terminate-session` | **Confirmed** (run 2). Both agents dead at +3 s, after `SIGHUP`/`SIGTERM` | not tested |
| 2a | `KillUserProcesses` is `no` | **Confirmed for Arch**: compiled-in default `no`, runtime `false` | same host |
| 3 | A `systemd-run --user` agent dies at final logout | **Confirmed.** `SIGTERM` 10 s after logout; dead at +18 s | **Confirmed** (A). Logout 22:37:17, manager `inactive` and unit gone by 22:37:44 |
| 3 | …unless a leftover keeps the session `closing` | **Confirmed.** Unit alive at +60 s; stopped about 10 s after the leftovers were killed | **Confirmed** (B). Unit alive at +63 s; manager `inactive` 18 s after the leftover was killed |
| 3a | Linger keeps the unit alive, and `disable-linger` stops it | **Confirmed.** Alive at +18 s with `State=lingering`; `SIGTERM` the same second as `disable-linger` | not tested |
| 4 | `$XDG_RUNTIME_DIR` is removed at logout | **Confirmed**, always after the user manager stopped | **Confirmed** (A, and B after the kill) |
| 4a | The runtime-dir watcher fires | **Not observed.** No `NOTICED` line, for the same reasons as on WSL2 | — |

### A driver bug on newer systemd

On this host's systemd 261, logind gives each user's service manager its own
session with `Class=manager` (`Service=systemd-user`). The WSL2 runs on
systemd 255 show none. The version that introduced them was not checked. The
manager session is listed next to the login session:

```
17 1001 credleasetest -     33186 user    pts/5 no -
18 1001 credleasetest -     33257 manager -     no -
```

`run.sh` takes the user's **last** session, so in the `exit` and `terminate`
scenarios it picked the `manager` session. That did not matter for `exit`,
which only prints the id. For `terminate`, though, `loginctl
terminate-session 18` hit the manager session. Login session 17 then ran
its full 120 s hold and ended by exiting, so run 1's `terminate` result is a
second `exit` run and says nothing about `terminate-session`.
`run-terminate.sh` filters on `$6 == "user"` and gives the result in the
table. WSL2 runs 1 and 2 have no manager sessions, so they are
unaffected.

**For the lease agent**, a user who is logged out still shows a
`manager` session while their user manager is up (`Sessions=34` in A at
+9 s). Any check that asks "does this user have a session left?" must count
only `Class=user` sessions.

### What changes for the spec

Nothing in the map's premise 5 changes. The limits it states (logoff is
best-effort, a `setsid` agent and any leftover process outlive logout, linger
keeps the agent alive) were measured again on a physical host with a newer
systemd, and over sshd.

## Still unverified

- Debian (12 or 13) and Ubuntu on real hardware, including their
  `KillUserProcesses` defaults. Arch and WSL2 Ubuntu both give `false`.
- A console or desktop login. sshd is now covered (run 3).
- `terminate-session` and linger for an sshd login. Both were measured
  only with `runuser-l` sessions.
- `KillUserProcesses=yes`, a non-default `UserStopDelaySec`, more than one
  session at a time, and leftover processes other than `setsid`.
- Which check blocks the cross-user connect: the directory mode or the socket
  mode.

To close the first two gaps, run the same driver as root on such a box. It
creates and deletes its own user `credleasetest`, turns linger on only for
that user, and turns it off again:

```sh
git clone https://github.com/mfic/cred && cd cred && git checkout research/lease-linux-ipc
sudo bash docs/research/lease-linux-ipc/run.sh 2>&1 | tee lease-linux-ipc-$(hostname).txt
```

It needs `python3`, `systemd-run`, `runuser`, `script` and `setpriv`, and
takes about 4 minutes. Check the output for these results:

1. `MATCH = True` twice, and `PermissionError ... errno=13` for `nobody`.
2. `busctl ... KillUserProcesses` gives `b false`, if Debian ships the same
   default.
3. In scenario `exit-unit-only`, the unit is `DEAD` at +18 s and
   `/run/user/<uid>` is gone.
4. In scenario `exit`, both `setsid-*` agents are `ALIVE` and the session is
   `closing` at +60 s. Everything is gone 18 s after the kill.
5. In scenario `terminate`, both `setsid-*` agents are `DEAD` at +3 s.
6. In scenario `linger`, the unit is `ALIVE` at +18 s with `State=lingering`,
   and `DEAD` 3 s after `disable-linger`.
7. No agent log line contains `NOTICED`.

For the sshd case, also log in once as a real user over ssh and run
`loginctl show-session $XDG_SESSION_ID -p Service -p Type -p Class`.
