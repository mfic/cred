# Per-user IPC for a lease agent, stdlib only

Research for [#16](https://github.com/mfic/cred/issues/16), part of the
leases map ([#14](https://github.com/mfic/cred/issues/14)).

**The question.** How does a per-user **lease agent** talk to its clients using
only the Python stdlib on Windows and Linux, and .NET from PowerShell 5.1 and
7? The question covers transport, caller identity, running in the
background, squatting, and the PowerShell client.

**The short answer.** It is feasible with the stdlib, but
`multiprocessing.connection` covers only Linux unchanged. On Windows its
`Listener` creates the pipe with a **NULL security descriptor**. The resulting
DACL grants **read to Everyone and to Anonymous**, and the API offers no way
to pass a different one. Restricting the pipe to the current user's SID
therefore takes `ctypes`, the same `ctypes`-against-advapi32 approach
`cred_store.current_user_sid()` already uses. No `pywin32` is needed.
Same-user verification is available on both sides:
`ImpersonateNamedPipeClient` at Identification level → token user SID on
Windows, and `SO_PEERCRED` on Linux. Both directions are covered: the client
can check the server's identity too, and that check is the squatting defence.

Premise 5 says reboot or logoff ends every lease. That holds **as stated on
Windows**: interactive processes are terminated at logoff, detached or not. On
Linux it **does not hold for a plain `setsid` daemon**. Whether a session
scope's processes are killed at logout is `logind`'s `KillUserProcesses=`.
Upstream sets that default to yes at compile time; **Debian builds it as
`false`**. A double-forked agent therefore outlives logout on Debian-family
systems, and it keeps the secrets in memory while it does. The fix is to run
the agent under the user's systemd manager (`systemd-run --user`). That
manager is stopped when the user's last session ends, so the agent goes with
it. Section 3 gives the details.

PowerShell 5.1 and 7 can both be clients. 5.1 has no `CurrentUserOnly`, so it
must verify the server itself. Choose one wire format for all four clients:
length-prefixed UTF-8 JSON in **byte** mode. Never use `pickle`
(`Connection.send`/`recv`).

Each claim is marked **[observed]** (measured on this machine),
**[documented]** (a primary source says so, linked), or **[source]** (read in
the CPython source shipped with the interpreter on this machine). Linux claims
are documented only. No Linux host was available, and the harness blocked
`wsl`. **PowerShell claims are documented only.** The sandbox this was
researched in refused to launch `powershell.exe`/`pwsh.exe`, so the
PS-client experiment was written but not run (see "Open questions").

## How the observations were made

| | |
|---|---|
| Host | Windows 11 Pro 10.0.26200, `de-DE`, session 1, standard (non-elevated) token |
| Python | 3.14.0 (`pythoncore-3.14-64`), stdlib only |
| Windows PowerShell / PowerShell 7 | 5.1 and 7.x installed; **not run** (sandbox refused) |
| Linux | none; documented claims only |

The scripts were throwaway Python run from a scratch directory outside the
repo. They covered: a `multiprocessing.connection` `Listener` whose pipe
handle was read back with `GetSecurityInfo` → SDDL; a `ctypes`/`_winapi`
server with an explicit DACL that reports each client's PID, SID, session and
impersonation level; and process-launch harnesses that close a hidden console
with `WM_CLOSE`, run `taskkill /T`, and close a kill-on-close job object. None
of them is committed.

## Verdict table

| Bullet | Verdict |
|---|---|
| Transport, Linux | **`multiprocessing.connection` (AF_UNIX) or plain `socket`**; socket in `$XDG_RUNTIME_DIR` |
| Transport, Windows | **`ctypes` needed** to set a DACL; `multiprocessing`'s `PipeListener` cannot |
| Default pipe ACL | **SY, BA, owner: full; Everyone + Anonymous: read** (documented and observed) |
| Restrict to user SID without pywin32 | **yes**: `ConvertStringSecurityDescriptorToSecurityDescriptorW` + `CreateNamedPipeW` via `ctypes` |
| Verify caller is same user | **yes**, both OSes; Windows also gets session id, Linux gets pid/uid/gid |
| Caller PID / process tree | PID **yes** on both; the tree only as a best-effort ppid walk, which is **racy and not a security boundary** |
| Detach, Windows | `DETACHED_PROCESS \| CREATE_NEW_PROCESS_GROUP` survives console close (observed); job objects can still kill it |
| Detach, Linux | `start_new_session=True` (setsid) survives terminal close; **survives logout on Debian** |
| Killed at logoff | **Windows: yes.** **Linux: only under `systemd --user` or `KillUserProcesses=yes`** |
| Squatting | Windows: pipe namespace is global → **client must check the server's SID**; Linux: 0700 runtime dir prevents it |
| PowerShell client | **yes** (`NamedPipeClientStream` on 5.1 + 7; `UnixDomainSocketEndPoint` on 7), documented, not run |

## 1. Transport

### What `multiprocessing.connection` actually does

**On Windows it creates the pipe with no security descriptor. [source]**
`Lib/multiprocessing/connection.py`, `PipeListener._new_handle`:

    _winapi.CreateNamedPipe(
        self._address, flags,                       # DUPLEX | OVERLAPPED [| FIRST_PIPE_INSTANCE]
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES, BUFSIZE, BUFSIZE,
        NMPWAIT_WAIT_FOREVER, _winapi.NULL)         # <- lpSecurityAttributes

`Listener(address, family='AF_PIPE')` takes no ACL parameter. The pipe mode
also omits `PIPE_REJECT_REMOTE_CLIENTS`, so remote SMB clients are not refused
at the pipe level.

**The default DACL that results. [documented]** [CreateNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea):
"If *lpSecurityAttributes* is NULL, the named pipe gets a default security
descriptor … The ACLs in the default security descriptor for a named pipe
grant full control to the LocalSystem account, administrators, and the creator
owner. They also grant read access to members of the Everyone group and the
anonymous account." The same text appears in [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).

**[observed]** Read back from a `Listener('\\.\pipe\…', family='AF_PIPE')`:

    O:<me>G:<me>-513D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<me>)(A;;FR;;;WD)(A;;FR;;;AN)

`WD` (Everyone) and `AN` (Anonymous) hold `FR`, which is `FILE_GENERIC_READ`.
Another local user can therefore open the agent's pipe **read-only**. The
protocol makes the client write first, so a read-only client cannot send a
handle. It can still occupy an instance and read whatever the server writes to
it. That is not acceptable for a secret server, and there is no reason to
accept it.

**On Linux it is a plain bound socket. [source]** `SocketListener` sets
`SO_REUSEADDR`, then calls `bind` and `listen`, and unlinks the path at close
through a finaliser. The socket file's mode comes from the umask.
`Connection` frames each message as a 4-byte big-endian signed length
(`!i`), and switches to `-1` plus an 8-byte length above 2 GiB.

**Windows Python has no `AF_UNIX`. [observed]** `hasattr(socket, 'AF_UNIX')`
is `False` on CPython 3.14 for Windows. A single "unix socket everywhere"
design is therefore not available in the stdlib, even though Windows 10+
supports AF_UNIX in the kernel.

**Both platforms frame messages differently. [source]** On Windows a
`PipeConnection` is message-mode: each `send_bytes` is one pipe message with
**no length header**. On Unix every message carries the `!i` header. A
PowerShell client has to match whichever framing the platform uses.

**`send()`/`recv()` pickle. [documented]** [multiprocessing docs](https://docs.python.org/3/library/multiprocessing.html#connection-objects):
"The `Connection.recv()` method automatically unpickles the data it receives,
which can be a security risk unless you can trust the process which sent the
message." The agent must only ever use `send_bytes`/`recv_bytes(maxlength)`,
with JSON inside. `recv_bytes` with no `maxlength` will allocate whatever
length the peer claims. **[source]**

### Restricting the pipe to the current user, stdlib only

**Works with `ctypes`; no pywin32. [observed]** Build an SDDL string from the
user's SID, which `cred_store.current_user_sid()` already obtains through
`ctypes`. Convert it with
`advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW`, wrap it in a
`SECURITY_ATTRIBUTES` struct, and pass it to `CreateNamedPipe`:

    O:<sid>D:P(A;;GA;;;<sid>)

Read back from the created pipe:

    O:<me>G:<me>-513D:P(A;;FA;;;<me>)

The DACL is protected (`P`, so nothing is inherited) and holds a single ACE.
SYSTEM and Administrators are absent, and that is fine: an administrator can
read any process's memory anyway, so leaving them out of the DACL protects
nothing and costs nothing.

**Two routes to the call, with different stability. [observed] [source]**

- **CPython's private `_winapi.CreateNamedPipe`** accepts the
  `SECURITY_ATTRIBUTES` *address* as an int (`ctypes.addressof(sa)`). Its
  argument clinic declares `security_attributes: LPSECURITY_ATTRIBUTES` using
  the pointer-as-integer converter, and that declaration is the same in 3.8
  ([`Modules/_winapi.c` on the 3.8 branch](https://github.com/python/cpython/blob/3.8/Modules/_winapi.c)).
  This worked on 3.14. It is a private module with no compatibility promise.
- **`kernel32.CreateNamedPipeW` through `ctypes`**: public, stable, and
  matches cred's existing style. You then also drive `ConnectNamedPipe`,
  `ReadFile` and `WriteFile` through ctypes (or `_winapi`). The simplest form
  that works is **blocking I/O with one thread per connected client**, which
  avoids overlapped I/O.

Recommended: ctypes for everything security-relevant (`CreateNamedPipeW`, the
SDDL, the identity checks). Whether to use `_winapi` for the read/write calls
is an implementation choice. Do not reuse `multiprocessing.connection.Listener`
on Windows.

Also set **`PIPE_REJECT_REMOTE_CLIENTS` (0x8)**, because premise 4 says same
machine. **[documented]** CreateNamedPipe: "Connections from remote clients
are automatically rejected." Set **`FILE_FLAG_FIRST_PIPE_INSTANCE`** on the
first instance as well (section 4).

**One user, several sessions. [documented]** The pipe namespace `\\.\pipe\`
is machine-wide; it is not per session. Microsoft's guidance: "To prevent
remote users or users on a different terminal services session from accessing
a named pipe, use the logon SID on the DACL for the pipe" ([Named Pipe Security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)).
Whether one user's console session and RDP session share one agent is a design
question, not a feasibility one; see "Open questions". A per-session agent
would need the logon SID in the DACL and the session id in the pipe name.

### Where the socket lives on Linux

**`$XDG_RUNTIME_DIR`, i.e. `/run/user/$UID`. [documented]**
[XDG Base Directory spec](https://specifications.freedesktop.org/basedir/latest/):
"The directory MUST be owned by the user, and they MUST be the only one having
read and write access to it. Its Unix access mode MUST be 0700." Also: "The
lifetime of the directory MUST be bound to the user being logged in", and "if
the user fully logs out the directory MUST be removed." Files in it "MAY be
subjected to periodic clean-up". To prevent that, touch the atime every 6
hours or set the sticky bit on the file.

[pam_systemd(8)](https://www.freedesktop.org/software/systemd/man/latest/pam_systemd.html)
is the usual provider. It creates the directory as a tmpfs at first login and
removes it "on the user's final logout".

**Permissions are enforced on the path. [documented]**
[unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html): "In the Linux
implementation, pathname sockets honor the permissions of the directory they
are in", and "connecting to a stream socket object requires write permission
on that socket". unix(7) also warns: "Portable programs should not rely on
this feature for security". That is why the identity check in section 2 is
needed as well as the 0700 directory.

Practical shape: `$XDG_RUNTIME_DIR/cred/agent.sock`, with the `cred/`
directory created `0700`. If `XDG_RUNTIME_DIR` is unset (some `ssh`,
`su`, container, or cron contexts), fall back to a directory such as
`/tmp/cred-$UID/` created with `os.mkdir(path, 0o700)`. Then confirm it with
`os.lstat`: it must be owned by the uid, have mode `0o700`, and not be a
symlink. If it already exists and fails those checks, refuse. Avoid the
**abstract namespace**. unix(7): "Socket permissions have no meaning for
abstract sockets", so any local user can connect to or squat on one.

**Stale socket files.** **[source]** `bind` fails with `EADDRINUSE` if the
path exists, and `multiprocessing` does not unlink before binding. The agent
must try to connect first. If the connection is refused, the file is stale:
unlink it, then bind.

## 2. Who is calling

### Windows

**The identity of the client: impersonate at Identification, read the token. [observed]**
After the server has read the first message, it calls
`ImpersonateNamedPipeClient(h)`, then
`OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE)`, then
`GetTokenInformation(TokenUser)`. It compares the result with its own SID and
then calls `RevertToSelf()`.

**[documented]** [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient)
impersonates "the security context of the last message read from the pipe".
The call is allowed when the requested level is "less than
SecurityImpersonation, such as SecurityIdentification", or when "the
authenticated identity is same as the caller". Both cases cover a same-user
agent without `SeImpersonatePrivilege`. The doc also warns: "If the function
call failed, no client requests should be executed."

This route checks the **thread's security context on the pipe**, not a PID.
There is no PID-reuse race, and it needs no access to the client process
object.

**Client PID and session. [observed]** `GetNamedPipeClientProcessId` and
`GetNamedPipeClientSessionId` both returned the connecting process's PID and
session 1. `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` →
`OpenProcessToken` → `TokenUser` gave the same SID as the impersonation route.
**[documented]** [GetNamedPipeClientProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)
has been available since Vista. Use the PID for logging and audit (a deferred
fog item on #14), not for authorisation: a PID can be reused once its process
has exited.

**Impersonation levels a client offers. [observed] [documented]** The level a
client offers depends on how it opens the pipe:

| Client | Level the server got |
|---|---|
| `multiprocessing.connection.Client` (no SQOS flags) | **Impersonation** |
| `_winapi.CreateFile(… SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION …)` | **Identification** |

[Impersonation Levels](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels):
"The SecurityImpersonation level is the default for named pipe, RPC, and DDE
servers". "SecurityIdentification: The server can get the identity and
privileges of the client, but cannot impersonate the client."

**cred's own clients should open the pipe with `SECURITY_SQOS_PRESENT |
SECURITY_IDENTIFICATION`.** Then a squatter that wins the name (section 4)
gets the client's identity and nothing more: it cannot act as the client.

**Process tree. [observed]** A Toolhelp snapshot
(`CreateToolhelp32Snapshot` / `Process32NextW`, through ctypes) exposes
`th32ParentProcessID`. Windows does not update that field when the parent
exits, and the parent's PID can then be reused. A ppid walk is therefore a
heuristic. It must not gate access, and premise 6 makes the lease handle the
deliberate gate anyway.

### Linux

**`SO_PEERCRED`. [documented]** [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html):
it returns a `struct ucred {pid, uid, gid}`, and "the returned credentials are
those that were in effect at the time of the call to connect(2), listen(2), or
socketpair(2)". From Python:

    struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))

`socket.SO_PEERCRED` is defined on Linux builds (CPython's `socketmodule.c`
exports it under `#ifdef SO_PEERCRED`). With `multiprocessing.connection`, get
at the fd through `socket.socket(fileno=os.dup(conn.fileno()))`. Using
`socket` directly is simpler.

It works **in both directions**. A client calling `getsockopt(SO_PEERCRED)` on
its connected socket gets the **server's** pid and uid, so a client can check
the agent as well.

**Process tree.** `/proc/<pid>/status` (`PPid:`) gives the parent, with the
same reuse caveat as on Windows. (unix(7) on man7.org does not document
`SO_PEERPIDFD`, the race-free pidfd variant added in Linux 6.5. It is not
needed here.)

## 3. Becoming a background process

### Windows

**Console close: `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` survives. [observed]**
A parent ran in its own hidden console and started three children. Closing
that console with `WM_CLOSE` sent `CTRL_CLOSE_EVENT` to everything attached to
it. The results:

| Child | After console close |
|---|---|
| parent (attached) | dead |
| `python.exe`, `DETACHED_PROCESS \| CREATE_NEW_PROCESS_GROUP` | **alive** |
| `pythonw.exe`, `CREATE_NEW_PROCESS_GROUP` only | **alive** (GUI subsystem, no console) |
| `python.exe`, inherits console | dead |

**[documented]** [HandlerRoutine](https://learn.microsoft.com/en-us/windows/console/handlerroutine):
`CTRL_CLOSE_EVENT` goes to "all processes attached to a console". A detached
process is attached to none ([Process Creation Flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags),
`DETACHED_PROCESS`: "the new process does not inherit its parent's console").
`CREATE_NEW_PROCESS_GROUP` also disables Ctrl+C for the new group.
`subprocess.DETACHED_PROCESS` and the related constants exist from Python 3.7.

**Two ways the agent can still be killed when its starter dies. [observed]**

1. **`taskkill /T`** (and tools that walk the ppid tree) killed the detached
   child, because its `th32ParentProcessID` still pointed at the parent. The
   fix is a **launcher that exits**. `cred lease` spawns the agent and returns,
   so the agent's recorded parent is dead and the tree walk never reaches it.
   Tested: with the launcher already gone, `taskkill /F /T` on the shell left
   the agent **alive**.
2. **Job objects with `KILL_ON_JOB_CLOSE`.** A child stays in its parent's job
   unless it breaks away:

   | Job limit | Spawn flags | Agent after job closes |
   |---|---|---|
   | KILL_ON_JOB_CLOSE | DETACHED | dead |
   | KILL_ON_JOB_CLOSE | DETACHED \| `CREATE_BREAKAWAY_FROM_JOB` | **spawn fails, `ERROR_ACCESS_DENIED`** |
   | KILL_ON_JOB_CLOSE \| BREAKAWAY_OK | DETACHED | dead |
   | KILL_ON_JOB_CLOSE \| BREAKAWAY_OK | DETACHED \| `CREATE_BREAKAWAY_FROM_JOB` | **alive** |

   **[documented]** `CREATE_BREAKAWAY_FROM_JOB`: "If the calling process is
   associated with a job, the job must set the JOB_OBJECT_LIMIT_BREAKAWAY_OK
   limit." The launcher should try with breakaway, and on
   `ERROR_ACCESS_DENIED` retry without it and warn that the agent will die with
   the hosting job. **[observed]** A Python started from this Git Bash was not
   in a job (`IsProcessInJob` → false). Which real hosts use kill-on-close jobs
   (Windows Terminal, VS Code, Claude Code, the OpenSSH server) was **not
   measured**.

**Logoff kills it, as premise 5 wants. [documented]**
[HandlerRoutine](https://learn.microsoft.com/en-us/windows/console/handlerroutine),
`CTRL_LOGOFF_EVENT`: "Note that this signal is received only by services.
Interactive applications are terminated at logoff, so they are not present
when the system sends this signal." [Logging Off](https://learn.microsoft.com/en-us/windows/win32/shutdown/logging-off):
"all processes in the logon session are terminated." This was not tested,
because testing it means logging the user off. **Lock, sleep, and RDP
disconnect are not logoff.** The session survives them, and so does the agent.
The spec should say so.

The only way out of logoff termination is to run as a service, which a
per-user agent never does. One documented trap does not apply: a library
installing a console control handler can make an app exit *at* logoff, and an
agent that is killed at logoff anyway loses nothing to that.

### Linux

**`subprocess.Popen(..., start_new_session=True)`** calls `setsid()` in the
child (POSIX, Python 3.2+). A new session has no controlling terminal, so the
terminal's `SIGHUP` on close never reaches the agent. Add the usual daemon
hygiene: `stdin`/`stdout`/`stderr` to `DEVNULL`, `cwd='/'`, and a launcher
that exits (the "double fork"). **[documented]** (setsid(2), credentials(7).)

**Logout does *not* reliably kill it. [documented]** This is the finding that
contradicts premise 5 as written.

- [logind.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/logind.conf.html),
  `KillUserProcesses=`: "If true, the scope unit corresponding to the session
  and all processes inside that scope will be terminated. If false, the scope
  is 'abandoned' … and processes are not killed. Defaults to 'yes'" … "The
  default configuration is set during compilation".
- **Debian builds it off:** `debian/rules` in
  [Debian's systemd packaging](https://salsa.debian.org/systemd-team/systemd/-/blob/debian/master/debian/rules)
  contains `-Ddefault-kill-user-processes=false`. Ubuntu builds from that
  packaging, which is an inference that was not checked separately. Other
  distributions vary.
- So on Debian, a `setsid` agent **outlives logout**. Its socket is deleted
  along with `$XDG_RUNTIME_DIR`, which leaves an orphaned process **still
  holding plaintext secrets in memory** until it expires them or the machine
  reboots.

**`systemd --user` fixes it. [documented]**
[pam_systemd(8)](https://www.freedesktop.org/software/systemd/man/latest/pam_systemd.html):
"If the last concurrent session of a user ends, the user's systemd instance
will be terminated too." `logind.conf` `UserStopDelaySec=` (default 10s)
delays that. A unit started with `systemd-run --user --unit=cred-agent
--collect -- python3 …/cred.py agent …` lives in `user@$UID.service`, not in
the session scope. It therefore dies with the user manager at final logout
**whatever `KillUserProcesses` says**. There are two exceptions:

- **lingering** (`loginctl enable-linger`) keeps the user manager running
  across logouts, and
- `UserStopDelaySec=infinity` does the same.

The spec should either refuse lingering users or document that lingering
breaks the logoff guarantee. cred already shells out to `systemctl` and talks
to systemd's socket (map, "two facts"), so this is not a new kind of
dependency.

**Belt and braces.** Whatever its launcher, the agent should also exit as soon
as its socket path or its runtime directory disappears. A cheap stat-poll does
it, using an `os.stat` comparison of inodes. That covers non-systemd hosts,
WSL without systemd, and `su`/`ssh` sessions without pam_systemd.

## 4. Squatting

### Windows

**The pipe name is first-come, machine-wide. [documented] [observed]** Any
process that can create `\\.\pipe\X` first owns X.
`FILE_FLAG_FIRST_PIPE_INSTANCE` protects the **agent**. [CreateNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea):
"creation of the next instance fails with ERROR_ACCESS_DENIED". **[observed]**
A second `Listener` on a live name raised `PermissionError [WinError 5]`.
That tells the agent it is not first. It does not tell a **client** which
server it reached.

There are two defences, and the second is what makes the first safe:

1. **The client verifies the server's SID before it sends the handle.**
   Two stdlib ways:
   - `GetNamedPipeServerProcessId` (observed returning the server's PID) →
     `OpenProcess` → token user;
   - `GetSecurityInfo(OWNER)` on the client's own pipe handle, which needs no
     process access. Section 5 has the PowerShell equivalent.
2. **The client opens with `SECURITY_IDENTIFICATION`**, so a squatter that
   wins the race still cannot impersonate it (section 2).

A same-user squatter passes both checks. That is accepted, because premise 4
puts the trust boundary at the user. The checks exist to stop **another user**
on the same machine, such as a second RDP user or a service account.

Put the user's SID in the pipe name (`\\.\pipe\cred-agent-<SID>`). That avoids
accidental collisions between users. It is **not** a security measure, because
names are predictable.

### Linux

**`$XDG_RUNTIME_DIR` is 0700 and owned by the user, so no other user can create
the socket there. [documented]** The `/tmp/cred-$UID` fallback is safe only if
the agent creates the directory itself, with `mkdir`'s atomic create plus the
`lstat` checks, and refuses when it already exists with the wrong owner or
mode. An attacker can pre-create a predictable `/tmp` name, and refusing turns
that into a denial of service rather than a disclosure. The client then checks
the server's uid with `SO_PEERCRED` before sending the handle.

## 5. PowerShell as a client

**Windows, 5.1 and 7: `System.IO.Pipes.NamedPipeClientStream`. [documented]**
It is in .NET Framework 3.5+ (`System.Core`) and in every .NET Core and .NET
version ([constructors](https://learn.microsoft.com/en-us/dotnet/api/system.io.pipes.namedpipeclientstream.-ctor)).
The overload `(serverName, pipeName, PipeDirection, PipeOptions,
TokenImpersonationLevel)` exists on both. Pass
`TokenImpersonationLevel.Identification`, the counterpart of section 2's SQOS
flags. The default is `None`. The constructor docs give the default but do not
say what `None` puts on the wire; that was not measured.

- **No `CurrentUserOnly` on 5.1.** [PipeOptions](https://learn.microsoft.com/en-us/dotnet/api/system.io.pipes.pipeoptions)
  `CurrentUserOnly`: "When used to create a NamedPipeClientStream instance,
  indicates that the pipe can only connect to a server created by the same
  user. On Windows, it verifies both the user account and elevation level."
  **[observed, indirect]** The string `CurrentUserOnly` occurs in PowerShell 7's
  `System.IO.Pipes.dll`. It does not occur in the .NET Framework 4.x
  `System.Core.dll` in the GAC, which does contain `NamedPipeClientStream`. So
  PS 7 gets the server check for free, and 5.1 has to do it by hand. One way is
  `$client.GetAccessControl().GetOwner([System.Security.Principal.SecurityIdentifier])`
  compared with `[Security.Principal.WindowsIdentity]::GetCurrent().User`,
  which is the same principal `cred-ps` already restricts files to (see
  `cred_store.current_user_sid()`). The other is `GetNamedPipeServerProcessId`
  through `Add-Type`. Neither was run.
- **Caveat on `CurrentUserOnly`'s elevation check.** It also compares
  elevation, so a non-elevated agent might reject an elevated PS 7 client, or
  the reverse. Whether elevated and non-elevated clients may share one agent is
  a spec decision.

**Linux, PS 7: `System.Net.Sockets.UnixDomainSocketEndPoint`. [documented]**
It is available from .NET Core 2.1 and in every .NET 5+ release
([docs](https://learn.microsoft.com/en-us/dotnet/api/system.net.sockets.unixdomainsocketendpoint)),
and PS 7 ships on .NET 8+. Use `new Socket(AddressFamily.Unix,
SocketType.Stream, ProtocolType.Unspecified)` and
`.Connect([UnixDomainSocketEndPoint]::new($path))`. Windows PowerShell 5.1 does
not exist on Linux, so no other case has to be covered.

**One wire format for four clients.** Use **byte-mode on Windows too, framed
exactly like `multiprocessing`'s Unix `Connection`**: a 4-byte big-endian
length, then UTF-8 JSON. Each client then speaks one protocol: Python on
Linux, Python on Windows, PS 5.1 on Windows, and PS 7 on either. The protocol
is a `BinaryReader` plus `IPAddress.NetworkToHostOrder` in .NET. It also lets
the Linux agent reuse `multiprocessing.connection.Connection` unchanged if it
wants to.

The alternative is message mode on Windows, which is what `multiprocessing`
uses. It works from .NET: set `ReadMode = Message` after connecting and loop on
`IsMessageComplete`. But it leaves two framings to test. Skip the `authkey`
HMAC handshake. Its job (proving the client holds a shared secret) is already
done by the lease handle in the request, and PowerShell would have to
reimplement it.

The PS client script used for the planned test was written and **not run**.
It opened `NamedPipeClientStream('.', name, InOut, None, Identification)`, set
`ReadMode = Message`, wrote one JSON request, and read until
`IsMessageComplete`.

## Open questions

- **PowerShell interop was not run.** Before the `cred-ps` ticket commits to
  the PS client, connect from PS 5.1 and PS 7 to a Python agent created with
  the restricted DACL, using the `Identification` level. Confirm the server
  sees Identification, and that 5.1's `GetAccessControl().GetOwner()` returns
  the agent's SID.
- **Which real hosts put children in kill-on-close jobs without
  BREAKAWAY_OK?** Candidates are Windows Terminal, the VS Code terminal,
  Claude Code's Bash tool, the Win32-OpenSSH server, and Task Scheduler. An
  agent started inside any of them dies with the host, even though it survives
  console close.
- **Per-user or per-session on Windows?** One user with a console session and
  an RDP session: does each session get its own agent (logon SID in the DACL,
  session id in the name), or is there one agent for the user? Logging off one
  session kills only the agent in that session.
- **Linux without systemd --user** (WSL without systemd, containers, `su`):
  is "exit when the runtime directory or socket vanishes" enough, or does the
  agent refuse to start there?
- **Lingering users:** refuse to start, warn, or document?
- **Elevation:** may an elevated client read from a non-elevated agent, or the
  reverse? `CurrentUserOnly` on PS 7 forbids mixing them; the Python checks
  above do not.
- **Linux claims are documented only**, including the Debian
  `KillUserProcesses` default and `SO_PEERCRED` from Python. A five-minute run
  on a Debian or Ubuntu box would promote them to observed.
