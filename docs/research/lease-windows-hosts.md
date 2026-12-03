# Which Windows hosts kill a detached lease agent

Research for [#23](https://github.com/mfic/cred/issues/23), part of the
leases map ([#14](https://github.com/mfic/cred/issues/14)). It follows on from
[#16](https://github.com/mfic/cred/issues/16)
(`docs/research/lease-agent-ipc.md` on branch `research/lease-agent-ipc`).

**The question.** The lease agent will be spawned from a few real hosts. Which
of them kill a detached agent once the thing that spawned it goes away? For
each host this records three things: (a) whether the detached spawn succeeds,
(b) whether the agent survives the host closing or being killed, and (c) the
job-object state of the host and the agent.

**The short answer, as far as measured.**

- **No host measured put the agent in a kill-on-close job that the probe
  could see.** The job the agent reports for itself lacked
  `KILL_ON_JOB_CLOSE`. In the Bash tool that was a `0x1800` job
  (`BREAKAWAY_OK | SILENT_BREAKAWAY_OK`); under Task Scheduler it was a `0x0`
  job. The agent was in no kill-on-close job whose handle a non-admin user can
  duplicate. Jobs held only by services, and jobs further out in a nesting
  chain, cannot be seen from here.
- **Task Scheduler rejects `CREATE_BREAKAWAY_FROM_JOB`** with
  `ERROR_ACCESS_DENIED` (winerror 5). Its job does not set `BREAKAWAY_OK`. The
  plain detached spawn works there, and that agent survived both the task
  finishing and `schtasks /End`. This is the case #16 predicted: the launcher
  must retry without breakaway when it gets access denied. Here the retry
  costs nothing, because that job does not kill on close.
- **Claude Code's Bash tool killed the agent when the launcher was still
  running, and spared it when the launcher had exited.** Each case was run
  once. Stopping a background command (`TaskStop`) killed both agents while
  their launcher was alive. Once the launcher had exited, `TaskStop` left both
  alive. This matches #16's `taskkill /T` finding. `claude.exe` does hold a
  kill-on-close job (`0x3c00`), but the agent was not a member of it.
- **Win32-OpenSSH kills a plain detached agent; breakaway saves it.**
  (Human run, 2026-12-03, below.) `sshd` puts each session's command in a
  `0x2800` job (`BREAKAWAY_OK | KILL_ON_JOB_CLOSE`), in session 0. The plain
  detached child died when the session ended; the
  `CREATE_BREAKAWAY_FROM_JOB` child survived. When the *client* dropped
  while the launcher was still running, the remote tree (`cmd`, launcher,
  plain child) lived on until the launcher exited, and then the plain child
  died. So the breakaway-first spawn is required, not optional.
- **Windows Terminal and VS Code's integrated terminal: the agent survives.**
  Closing the WT window and VS Code's *Kill Terminal* killed a launcher that
  was still running, but every child survived, with and without breakaway.
  Neither host put the launcher in a kill-on-close job (WT: `0x1800`;
  VS Code: `0x800` `BREAKAWAY_OK`).
- **Still unmeasured:** Claude Code itself exiting, Task Scheduler
  `ExecutionTimeLimit` expiry, non-interactive and elevated tasks, a WT
  *single tab* close in isolation (the run closed the whole window), and
  every machine but this one.

## Summary table

| Host | (a) detached spawn | (a) + `CREATE_BREAKAWAY_FROM_JOB` | (b) agent survives | (c) job the agent lands in / host job |
|---|---|---|---|---|
| Claude Code Bash tool (fg command ends) | ok | ok | **yes** | agent: `0x1800` BREAKAWAY_OK\|SILENT_BREAKAWAY_OK. `claude.exe` holds a `0x3c00` job (DIE_ON_UNHANDLED_EXCEPTION\|BREAKAWAY_OK\|SILENT_BREAKAWAY_OK\|KILL_ON_JOB_CLOSE): members `claude.exe`, sometimes plus one `bash.exe`; never the agent |
| Claude Code Bash tool, `TaskStop`, launcher still running | ok | ok | **no** (both flag sets) | same |
| Claude Code Bash tool, `TaskStop`, launcher already exited | ok | ok | **yes** (both flag sets) | same |
| Claude Code itself exiting | - | - | *unverified* | agent not in `claude.exe`'s kill-on-close job (observed, duplicable jobs only); exit not tested |
| Task Scheduler, task finishes | ok | **fails, winerror 5** | **yes** | own job of launcher and agent: `0x0` (no limit flags); both are also members of the `0x1800` job |
| Task Scheduler, `schtasks /End` while launcher runs | ok | **fails, winerror 5** | **yes** | same |
| Windows Terminal, window close, launcher exited / still running | ok | ok | **yes** / **yes** (launcher killed) | launcher: `0x1800` |
| Windows Terminal, before the human run | - | - | - | WT, OpenConsole and WT's shells: `IsProcessInJob` true; all are members of the `0x1800` job; no job held by WT or OpenConsole |
| VS Code *Kill Terminal*, launcher exited / still running | ok | ok | **yes** / **yes** (launcher killed) | launcher: `0x800` BREAKAWAY_OK; plain child `0x800`, breakaway child `0x1800` |
| VS Code, before the human run | - | - | - | no integrated terminal was open; Code.exe processes hold several kill-on-close jobs (below) |
| Win32-OpenSSH, session ends normally | ok | ok | plain: **no**; breakaway: **yes** | launcher, plain child: per-session `0x2800` BREAKAWAY_OK\|KILL_ON_JOB_CLOSE, session 0 |
| Win32-OpenSSH, client drops while launcher runs | ok | ok | plain: **no**, once the launcher exited; breakaway: **yes** | same |
| Win32-OpenSSH, before the human run | not run | not run | not run | `sshd` stopped (StartType Manual); `ssh localhost` → connection refused |

## Setup and method

| | |
|---|---|
| Host | Windows 10.0.26200.9168 (`ver`), German UI, session 1, not elevated (`IsUserAnAdmin` false): `evidence/environment.txt` |
| Python | 3.14.0 (`python -VV`, same file), stdlib + `ctypes` only |
| Claude Code | `claude.exe` running in `pwsh.exe` inside **WezTerm** (`wezterm-gui.exe`), not Windows Terminal (`evidence/bash-fg.launch.txt`, ancestry) |

The scripts are in [`lease-windows-hosts/`](lease-windows-hosts/):

- `probe.py launch --out DIR --tag T [--stay S]` reports the launcher's own job
  state. It then spawns two `python.exe` children with the #16 flags,
  `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` (`0x208`) and the same plus
  `CREATE_BREAKAWAY_FROM_JOB` (`0x1000208`), and records success or the
  `OSError`. After that it exits, or waits S seconds so it can be killed.
  Each child writes its own job state to `DIR/<tag>-<flags>.child.json` and
  sleeps until `DIR/STOP` exists or 900 s have passed.
- `probe.py check --out DIR` reports whether each recorded child is still
  alive. It matches PID **and** process creation time, so a reused PID does
  not count. `probe.py cleanup` creates the STOP file and terminates any
  survivor.
- Job state of a process **itself** comes from `IsProcessInJob(self, NULL)`
  and `QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation)` →
  `LimitFlags`, plus `JobObjectBasicProcessIdList`. With a NULL handle that
  query covers the job of the calling process. Which job that is when jobs
  are nested is not something this run established.
- Job state of **other** processes (`probe.py jobs PID…`, `hostjobs.py`)
  comes from enumerating every handle in the system with
  `NtQuerySystemInformation(SystemExtendedHandleInformation)`. The probe keeps
  the handles whose type index matches a job it created itself, duplicates
  each one with `JOB_OBJECT_QUERY` only, and tests membership with
  `IsProcessInJob(target, dup)`. On this build the kernel `Object` addresses
  come back as 0 for a non-admin caller (`Object field nonzero anywhere:
  False`, from a run whose output was not kept), so the probe tells jobs apart
  with `CompareObjectHandles`. **Limit:** a job whose only handles live in
  processes this user cannot open with `PROCESS_DUP_HANDLE` (services,
  `System`) is invisible from outside. The `0x1800` job is one of these. It
  is known only because processes inside it query it about themselves.
- `task.py` writes the one-shot Task Scheduler XML: current user,
  `InteractiveToken`, `LeastPrivilege`, hidden, `pythonw.exe` so no window
  appears, a disabled trigger set in 2099, and runs only via `schtasks /Run`.
  The agent it spawns is still `python.exe`.

Raw output is in [`lease-windows-hosts/evidence/`](lease-windows-hosts/evidence/).
The repo is public, so process names unrelated to the hosts under test were
replaced with `<other>` before committing. PIDs, flags and counts are
unchanged. Two files were rebuilt verbatim from the session transcript after
a faulty first redaction pass damaged them: `bash-fg.check.txt` and
`session-job-members-1555-excerpt.txt`. That excerpt keeps only the lines
relevant to the probe children. `transcript-restored.txt` holds command
output that was shown during the session but not tee'd at the time: the
pre-`TaskStop` listings and the `schtasks /Query` states. That too is
verbatim from the transcript.

## Claude Code's Bash tool

**Spawn: both flag sets succeed. [observed]** The launcher ran as
`python.exe <- bash.exe <- bash.exe <- bash.exe <- claude.exe(38216) <- pwsh.exe
<- wezterm-gui.exe <- explorer.exe`. It was in a job with `LimitFlags 0x1800`
(BREAKAWAY_OK | SILENT_BREAKAWAY_OK) and 276 members. Both children started
(`evidence/bash-fg.launch.txt`).

**The command ending does not kill it. [observed]** The checks ran in a later
tool call, after the launching command had returned. Both children were alive
(`evidence/bash-fg.check.txt`).

**`TaskStop` on a background command kills it while the launcher is alive.
[observed]** The launcher ran with `--stay 300` as a background command and
was stopped with `TaskStop`. Before the stop, the launcher was running and
both children had written their reports. The run directory held no STOP file
(`evidence/transcript-restored.txt`, first block). Afterwards the launcher was
gone, and so were **both** children, the breakaway one included
(`evidence/bash-bg.check.txt`). Nothing in the probe makes a child exit
before 900 s except the STOP file. The children were therefore terminated from
outside. The breakaway child died too, and the agent was not in `claude.exe`'s
kill-on-close job. That points at a walk of the process tree, as with #16's
`taskkill /T`, rather than at a job. *How* Claude Code kills the tree was not
observed.

**`TaskStop` after the launcher has exited leaves it alive. [observed]** The
background command was `probe.py launch …; sleep 300`. Because `;` runs the
two in sequence, the launcher had returned before `sleep` started, and the
shell kept running. Both children were alive before the stop
(`evidence/transcript-restored.txt`, second block). After `TaskStop`, two of
the shell's bash PIDs were confirmed gone. The check printed no line for the
third, 42368. Both children were alive (`evidence/bash-bg-exited.check.txt`).
This supports #16's advice that `cred lease` must spawn the agent and
**exit**. Each `TaskStop` case was run once.

**Job state. [observed]**

- The agent (either flag set) is in the `0x1800` job, the same flags the
  launcher had (`evidence/bash-*-*.child.json`). The breakaway child is still
  a member of a `0x1800` job. PID 29728 appears in that job's member list in
  `evidence/session-job-members-1555-excerpt.txt`. So `CREATE_BREAKAWAY_FROM_JOB`
  did not leave the agent outside every job. Why is unexplained (see open
  questions). It does not matter here, because the job has no
  `KILL_ON_JOB_CLOSE`.
- Every running `claude.exe` holds one job with `LimitFlags 0x3c00`
  (DIE_ON_UNHANDLED_EXCEPTION | BREAKAWAY_OK | SILENT_BREAKAWAY_OK |
  KILL_ON_JOB_CLOSE) (`evidence/host-jobs.txt`, `evidence/code-snapshot.txt`).
  The job held by `claude.exe(38216)`, this session, varied between
  snapshots. In `bash-fg.check.txt` and `code-snapshot.txt` it had one
  member, `claude.exe`. In `host-jobs.txt`, also captured during a Bash tool
  command, it had two: `claude.exe` and one `bash.exe`. Which bash that was
  is not recorded. The probe children were in no duplicable job
  (`evidence/bash-fg.check.txt`: "no job whose handle this user can duplicate
  contains it"). So even when a Bash-tool shell sits in the kill-on-close
  job, the agent further down the tree was not seen in it.
- **[documented]** `0x3c00` is exactly the flag set of libuv's global job:
  `BREAKAWAY_OK | SILENT_BREAKAWAY_OK | DIE_ON_UNHANDLED_EXCEPTION |
  KILL_ON_JOB_CLOSE`. libuv assigns every child spawned *without*
  `UV_PROCESS_DETACHED` to that job, "so windows will kill it when the parent
  process dies". Thanks to `SILENT_BREAKAWAY_OK`, "only the processes that we
  explicitly add are affected, and *their* subprocesses are not"
  (`evidence/libuv-process-c-excerpt.txt`, `src/win/process.c` on `v1.x`).
  That `claude.exe` uses libuv is an inference from the identical flags. It
  was not checked.

**Claude Code exiting: unverified.** It was not tested, because this session
runs inside Claude Code. The agent is not in `claude.exe`'s kill-on-close job,
so that job closing should not reach it. Whether Claude Code tree-kills its
shells at exit is unknown. If it does, a launcher that has already exited
protects the agent, as in the `TaskStop` case above.

## Task Scheduler

Two one-shot tasks ran: `cred-probe-23-exit`, where the launcher exits at
once, and `cred-probe-23-end`, where the launcher stays 240 s. Both were
started with `schtasks /Run`.

**Spawn: detached ok; breakaway fails with access denied. [observed]**
The launcher was `pythonw.exe <- svchost.exe(2744) <- services.exe`.
`svchost.exe(2744)` hosts the `Schedule` service
(`evidence/schedule-svchost.txt`). The launcher was in a job with
**`LimitFlags 0x0`**, so no BREAKAWAY_OK. `CREATE_BREAKAWAY_FROM_JOB` raised
`PermissionError: [WinError 5]`, and the plain detached spawn succeeded
(`evidence/sched-exit.launch.txt`, `evidence/sched-end.launch.txt`).

**The agent survives the task finishing and `schtasks /End`. [observed]**

- `cred-probe-23-exit`: the task returned to *Bereit* (ready) with last
  result 0 (`evidence/transcript-restored.txt`, third block). The launcher
  was gone and the child was alive (`evidence/sched-exit.check.txt`).
- `cred-probe-23-end`: while the task was *Wird ausgeführt* (running), the
  child was alive (`evidence/transcript-restored.txt`, fourth block). The
  launcher was set to wait 240 s, and `/End` came well inside that window. So
  it was running when the task was ended. That follows from the timing; no
  liveness check of the launcher was recorded. After `schtasks /End` the
  task was *Bereit*, the launcher was gone and the child was **alive**
  (`evidence/sched-end.check.txt`). `/End` did not kill the launcher's child
  here.

**Job state. [observed]** The task job (`0x0`) also contains
`PowerToys*.exe` processes. When the first launcher ran it had 12 members.
When the second launcher started it had 13, including a `python.exe`. The
first task's child (49856) was alive then, so that `python.exe` is probably
it. Each child reports `0x0` as its own job (`sched-*-detached.child.json`).
The job therefore outlives a single task run, and processes not started by
these tasks share it. Who creates it is unknown. The same children also appear in the
`0x1800` job's member list (`evidence/session-job-members-1555-excerpt.txt`:
PIDs 45472, 49856). So a task's processes are in at least two jobs.

**Not tested:** expiry of `ExecutionTimeLimit` (unverified whether it behaves
like `/End`), tasks run "whether user is logged on or not" (a different logon
session), and elevated tasks.

## Windows Terminal

**Measured only from outside. [observed]** Two `WindowsTerminal.exe`
processes were running, with `OpenConsole.exe` and `pwsh.exe` /
`powershell.exe` tabs (`evidence/host-trees.txt`). For all of them
`IsProcessInJob(any)` was true, and no job this user can duplicate contains
them (`evidence/wt-jobs.txt`). Every one of these PIDs is a member of the
`0x1800` job (`evidence/session-job-members.txt`). Neither
`WindowsTerminal.exe` nor `OpenConsole.exe` holds any job handle among the
duplicable jobs (`evidence/host-jobs.txt`).

What that shows: WT does not hold a kill-on-close job of its own. The only
job its shells are known to be in has no `KILL_ON_JOB_CLOSE`. What it does
not show: whether closing a tab or window tree-kills the shell's descendants,
and whether a service-held job also contains them. Both need the checklist.

## VS Code integrated terminal

**No integrated terminal was open, so nothing could be measured. [observed]**
No shell process exists under any `Code.exe` (`evidence/host-trees.txt`,
`evidence/code-snapshot.txt`). `Code.exe` processes hold several kill-on-close
jobs. The details below come from `evidence/code-snapshot.txt`, which took the
job holders, the tree and the `--type` roles in one run:

- the main process `Code.exe(23720)`: `0x2108`, `0x2000`, `0x3c00` and
  `0x2508` (twice), each with only `Code.exe` as member;
- NodeService utility processes hold `0x3c00` jobs. The one held by
  NodeService `Code.exe(37752)` has 7 members, including `codex.exe`,
  `pet.exe` and `wsl.exe`. All three are direct children of 37752 in the same
  snapshot. That pattern matches libuv's global job (inference). An earlier
  capture (`host-jobs.txt`, `host-trees.txt`) shows the same pattern under
  PID 12768. By the next capture 12768 had been replaced by 37752; it is
  probably the same restarted service (unverified).

Integrated-terminal shells are started through the pty host (node-pty /
ConPTY). Whether they land in such a job, and whether *Kill Terminal* or
closing the window tree-kills their descendants, is **unverified**. If the
pattern is the libuv one, the shell's child (the launcher) and grandchild
(the agent) would silently break away and escape the job. This, too, is
unverified.

## Win32-OpenSSH

**Not run. [observed]** `Get-Service`: `sshd` *Stopped*, StartType *Manual*;
`ssh-agent` *Stopped*, *Disabled*. No TCP socket is bound to port 22, and
`ssh -o BatchMode=yes localhost exit` → "Connection refused", rc 255
(`evidence/ssh.txt`). Starting `sshd` changes the machine's state, so it was
not attempted and was left to the checklist. That it needs elevation is
assumed, not tested.

## Human run, 2026-12-03

The human ran the checklist cases WT-1/WT-2 (by closing the whole WT window),
VS-1, VS-2 and SSH-1 on the same workstation, non-elevated, with `sshd`
started elevated. The agent ran every `check`. Raw: redacted launch and
child job state in `evidence/human-run-2026-12-03.json` (job member lists
dropped except for the SSH jobs), check output and timeline in
`evidence/human-run-2026-12-03.check.txt`. **[observed]** unless marked.

- **Windows Terminal.** The first close did not happen: both tab shells were
  still alive at the first check, so that check is discarded. The human then
  closed the WT window: `WindowsTerminal.exe`, both `pwsh` tabs, and the
  launcher still in its 600 s wait were all gone. All four children were
  alive. Launcher and children are in the `0x1800` session job.
- **VS Code.** After *Kill Terminal* the `pwsh` shells and both launchers
  were gone, including the one still waiting. All four children were alive.
  The launcher's job is `0x800` (`BREAKAWAY_OK` only; 89-90 members,
  including `Code.exe` and `explorer.exe`). The plain child stayed in it; the
  breakaway child landed in the `0x1800` session job.
- **OpenSSH.** Both logins were password logins to `127.0.0.1`. The
  session's `cmd.exe` and the launcher run in **session 0** in a per-session
  job `0x2800` (`BREAKAWAY_OK | KILL_ON_JOB_CLOSE`; members `cmd.exe`,
  `conhost.exe`, `python.exe`). No `SILENT_BREAKAWAY_OK`, so a plain
  detached child stays in it.
  - *Session ends normally* (`ssh localhost "… launch"`, launcher exits at
    once): the plain child was dead at the first check; the breakaway child
    was alive.
  - *Client drops while the launcher runs* (Ctrl+C at 14:38:01, logged as
    "disconnected by user"): the per-connection `sshd` process exited, but
    `cmd`, `conhost`, the launcher and *both* children were still alive at
    14:38:26. By 14:44:25, after the launcher's wait ended (about 14:43:15),
    `cmd`, `conhost` and the launcher were gone, and the plain child was
    dead; the breakaway child was alive. *Inference:* the job is closed when
    the session's command exits, not when the client drops. The holder of
    the job handle was not visible to a non-admin probe, and the exact moment
    of death between 14:38:26 and 14:44:25 was not observed.
- **Not tested:** an agent started over SSH runs in session 0 under a
  network logon. Whether a client in the interactive session can reach its
  pipe (the DACL is per-SID, so probably yes), and whether it outlives the
  user's interactive logoff, were not measured.

## Cleanup

`evidence/cleanup.txt` is the raw output of `probe.py cleanup` for each run
directory. `cleanup` prints a `terminated …` line for every survivor it
kills, and the file has none. Every child was already gone after the STOP
file. No probe `python` processes remained, and no `cred-probe*` scheduled
tasks remained (`evidence/cleanup.txt`, `evidence/sched-cleanup.txt`). No
pipes were created.

## Human checklist

Run these in a normal (non-elevated) shell unless a step says otherwise. Each
case writes to its own directory, so they can run in any order. Children exit
on their own after 900 s even if cleanup is forgotten.

**0. Setup (once, in `cmd.exe`):**

```bat
mkdir C:\Users\quest\AppData\Local\Temp\cred23
git -C C:\Users\quest\projects\creds-helper fetch origin research/lease-windows-hosts
git -C C:\Users\quest\projects\creds-helper show origin/research/lease-windows-hosts:docs/research/lease-windows-hosts/probe.py > C:\Users\quest\AppData\Local\Temp\cred23\probe.py
```

(`cmd`'s `>` copies the bytes unchanged. Windows PowerShell 5.1's `>` would
write UTF-16.)

**WT-1. Windows Terminal, launcher already exited, close the tab.**
Open a **new** WT tab (PowerShell) and run:

```powershell
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py launch --out C:\Users\quest\AppData\Local\Temp\cred23\wt-tab --tag wt-tab
```

Close **that tab** (Ctrl+Shift+W or its ×). From any other shell:

```powershell
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py check --out C:\Users\quest\AppData\Local\Temp\cred23\wt-tab
```

**WT-2. Windows Terminal, launcher still running, close the tab.**
New WT tab:

```powershell
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py launch --out C:\Users\quest\AppData\Local\Temp\cred23\wt-stay --tag wt-stay --stay 600
```

Wait until it has printed its JSON, then close that tab while it is still
waiting. Check:

```powershell
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py check --out C:\Users\quest\AppData\Local\Temp\cred23\wt-stay
```

**WT-3 (optional). Windows Terminal, close the whole window.** Open a **new
WT window** (Ctrl+Shift+N) with one tab, run the WT-1 command with `wt-win`
in place of `wt-tab` in both places, close that window, then check `wt-win`.

**VS-1. VS Code, launcher already exited, kill the terminal.** In VS Code
open a **new** integrated terminal (Ctrl+Shift+`) and run:

```powershell
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py launch --out C:\Users\quest\AppData\Local\Temp\cred23\vscode --tag vscode
```

Click the trash-can icon (*Kill Terminal*) for that terminal. Check from
another shell:

```powershell
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py check --out C:\Users\quest\AppData\Local\Temp\cred23\vscode
```

**VS-2. VS Code, launcher still running, kill the terminal.** As VS-1 but
with `--out C:\Users\quest\AppData\Local\Temp\cred23\vscode-stay --tag
vscode-stay --stay 600`. Kill the terminal while it waits, then check
`vscode-stay`.

**SSH-1. Win32-OpenSSH (needs elevation and a key or password for
`localhost`).** In an **elevated** PowerShell: `Start-Service sshd`. Then in
a normal shell (the remote default shell is `cmd`):

```powershell
ssh localhost "python C:\Users\quest\AppData\Local\Temp\cred23\probe.py launch --out C:\Users\quest\AppData\Local\Temp\cred23\ssh --tag ssh"
ssh localhost "python C:\Users\quest\AppData\Local\Temp\cred23\probe.py launch --out C:\Users\quest\AppData\Local\Temp\cred23\ssh-stay --tag ssh-stay --stay 600"
```

Press Ctrl+C in the second one once it has printed its JSON, or close that
terminal, so the session drops while the launcher is running. Check both:

```powershell
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py check --out C:\Users\quest\AppData\Local\Temp\cred23\ssh
python C:\Users\quest\AppData\Local\Temp\cred23\probe.py check --out C:\Users\quest\AppData\Local\Temp\cred23\ssh-stay
```

Afterwards, in the elevated PowerShell: `Stop-Service sshd`.

**Cleanup (after all checks):**

```powershell
Get-ChildItem C:\Users\quest\AppData\Local\Temp\cred23 -Directory | ForEach-Object { python C:\Users\quest\AppData\Local\Temp\cred23\probe.py cleanup --out $_.FullName }
```

**What to send back:** the output of every `check`, and the `<tag>.launch.json`
from each directory. The launch file records the launcher's job flags and
whether the breakaway spawn succeeded in that host.

## Open questions

- **What the `0x1800` job is.** It contains `explorer.exe(32696)` and
  practically the whole interactive session: 274 to 294 members across the
  runs. No job whose handle this user can duplicate matches it. So its holder
  is probably a process this user cannot open, such as a service or
  `System`. That is inference; the holder was not identified. A second `explorer.exe(34240)` is *not* in it
  (`evidence/session-job-members.txt`). #16 saw a Git Bash Python *not* in
  any job on this same machine. Whether something changed since then, or the
  job depends on how the session's processes were started, is unknown. It is
  harmless for the agent as long as it lacks `KILL_ON_JOB_CLOSE`, but that
  is a property of this machine, not of Windows.
- **Why the breakaway child is still in a `0x1800` job.** It was spawned with
  `CREATE_BREAKAWAY_FROM_JOB` from a `0x1800` job and was still a member of a
  `0x1800` job afterwards. Possible causes are nesting, or the job being
  assigned after creation rather than inherited. Neither was tested.
- **Claude Code exit, `ExecutionTimeLimit` expiry, non-interactive and
  elevated tasks, WT, VS Code, OpenSSH**: see the sections above and the
  checklist.
- **Other machines.** Every observation comes from this one workstation.
  The `0x1800` session job in particular may be specific to software
  installed here.
