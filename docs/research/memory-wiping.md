# What wiping a secret from a Python process's memory can and cannot guarantee

Research for [#15](https://github.com/mfic/cred/issues/15), part of the leases
map ([#14](https://github.com/mfic/cred/issues/14)).

**The question.** Premise 5 keeps lease values only in the memory of a per-user
lease agent, and premise 1 makes "the lease ended" exactly as true as that
copy's destruction. What can a Python 3.8+ process, stdlib only (`ctypes`
allowed), honestly claim about destroying a secret it holds, on Windows and
Linux?

**The short answer.** Less than "wiped", more than nothing. Three things are
**achievable** and testable: (1) the agent stops *serving* the value at expiry;
(2) the one canonical copy, held in a page-locked buffer the agent owns, is
overwritten with zeros; (3) when the agent process exits, every page it owned is
reclaimed by the OS and never handed to another process unzeroed. Everything
else — freed interpreter blocks, kernel pipe buffers, pagefile, crash dumps,
hibernation — is **best-effort or impossible**, and some of it is worse than
the issue feared: an ordinary `bytes(ba)`, `.decode()` or `socket.recv()` leaves
a full plaintext copy behind **after** it is freed and garbage-collected, and on
Windows the stdlib has **no public way** to read a named pipe into a caller's
buffer at all.

Two findings change the design, not just the wording:

- **CPython's debug allocator hooks scrub freed memory.** Starting the agent
  with `-X dev` (or `PYTHONMALLOC=debug`) fills every freed Python-allocator
  block with `0xDD`. Measured: every freed-copy remnant in the test set went
  from 1–13 copies to **0**, except `os.environ`, which is not Python's
  allocator. This turns "the interpreter leaks copies" from impossible to
  best-effort, at a CPU cost the agent can afford.
- **Same-user reading is the real bound, and it is not uniform.** On Linux,
  `prctl(PR_SET_DUMPABLE, 0)` makes `/proc/<pid>/mem` and `ptrace` require
  `CAP_SYS_PTRACE` — a same-user peer is locked out by the kernel. On Windows a
  deny-all process DACL is **undone in one call** by any same-user process
  (owner's implicit `WRITE_DAC`, observed); an `OWNER RIGHTS` ACE closes that,
  but the process's **threads stay openable with `SET_CONTEXT`** (observed),
  and any elevated process holds `SeDebugPrivilege`. Wiping protects against
  *later* readers of leftover memory; it does nothing against a reader *during*
  the lease, and the spec should say so.

Every claim is graded:

- **[observed]** — measured on this machine with a throwaway script (below).
- **[documented]** — a primary source says so; quoted and linked.
- **[source]** — read from CPython source at a named tag; true for that code,
  never promised.
- **[unverified]** — neither; stated as open, with what would close it.

And every capability is classified **achievable** (the spec may claim it),
**best-effort** (the agent should do it, the spec must not promise it), or
**impossible** (the spec states it as a limit).

## How the observations were made

| | |
|---|---|
| Host | Windows 11 Pro 10.0.26200, unelevated (`IsUserAnAdmin` = 0) |
| Python | CPython 3.14.0 x64 (python.org build, pymalloc, GIL) |
| Version checks | CPython `v3.8.0` source for the 3.8 floor |
| Linux | **not observed** — no Linux host available; Linux claims are [documented] only |

The copy counter is a script that keeps a 24-byte secret in a `bytearray`
(built byte by byte so no `bytes` copy ever exists), stores a masked copy so the
needle can be rebuilt at scan time, then walks its own address space with
`VirtualQuery` + `ReadProcessMemory` into a preallocated buffer and counts
occurrences outside the secret, the needle and the scan buffer. Each operation
ran in a **fresh process** (cumulative runs muddle results because freed blocks
are reused). It counts copies *while the derived object is alive* and *after
`del` + `gc.collect()`*. A second variant searches only bytes 8–24 of the secret,
which catches blocks whose first 8 bytes were overwritten by the allocator's
free-list pointer. The peer test spawns a holder process and reads it from a
sibling. Scripts lived in a scratch directory and are not committed.

## Verdict table

| Claim | Windows | Linux | Class |
|---|---|---|---|
| Agent refuses to serve after expiry | yes | yes | **achievable** |
| One canonical copy, zeroed at expiry | yes, if the value never leaves a `bytearray`/`mmap` | same | **achievable** |
| Value reaches the agent with no immutable copy | **no** via stdlib named pipes; `ctypes` `ReadFile` needed | yes, `socket.recv_into` | achievable on Linux; achievable-with-ctypes on Windows |
| Value leaves the agent with no copy | yes, `sendall(memoryview)` / `WriteFile` on a buffer | yes | **achievable** |
| No *freed* copies left in the interpreter | only with `-X dev` / `PYTHONMALLOC=debug` | same (not observed) | **best-effort** |
| Canonical copy never in pagefile / swap | `VirtualLock`, ~128 KiB default, raisable | `mlock`, `RLIMIT_MEMLOCK` (8 MiB default since 5.16) | **achievable** for the canonical buffer only |
| Excluded from crash dumps | WER only: `WerRegisterExcludedMemoryBlock`, `WerSetFlags(NOHEAP)` | `PR_SET_DUMPABLE 0`, `MADV_DONTDUMP` | best-effort (Win) / achievable (Linux core dumps) |
| Excluded from hibernation image | no mechanism | only `memfd_secret` (5.14+, syscall via ctypes) | **impossible** (Win) / best-effort (Linux) |
| Process exit leaves nothing for another process | yes, pages zeroed before reuse | yes | **achievable** |
| Same-user process cannot read the agent *during* a lease | no | yes with `PR_SET_DUMPABLE 0`, minus root/`CAP_SYS_PTRACE` | **impossible** (Win) / achievable against unprivileged peers (Linux) |
| Copies outside the agent (consumers, `cred exec` children, kernel buffers) destroyed | no | no | **impossible** — premise 1 already says so |

## 1. Keeping the value in a `bytearray` end to end

### Which stdlib operations leave copies

Fresh process per row; "alive" is while the derived object exists, "freed" is
after `del obj; gc.collect()`. Full 24-byte matches, then the 16-byte tail
search where it differs. **[observed]**

| Operation | alive | freed (default) | freed (tail search) | freed under `-X dev` |
|---|---|---|---|---|
| `bytes(ba)` | 1 | **1** | 1 | 0 |
| `ba.decode()` | 1 | **1** | 2 | 0 |
| `ba.decode().encode()` | 1 | **1** | | |
| `f"x={ba.decode()}"` | 1 | **1** | | 0 |
| `json.dumps({"v": ba.decode()})` | 1 | **1** | | 0 |
| `json.loads(json.dumps(...))` | 2 | **2** | 3 | 0 |
| `ba[:]` (bytearray slice) | 1 | 0 | **1** | 0 |
| `io.BytesIO(ba)` | 1 | **1** | | 0 |
| `socket.recv(n)` → `bytes` | 1 | **1** | | 0 |
| `bytearray` grown by `append`, then zeroed | 1 | **1** | **13** | 0 |
| `os.environ[...] = s; del os.environ[...]` | 2 | **1** | 1 | **1** |
| `memoryview(ba)[:]` | 0 | 0 | | |
| `hmac.compare_digest(ba, other)` | 0 | 0 | | |
| `ba.hex()`, `base64.b64encode(ba)` | 0 plaintext | 0 | | |
| `sendall(ba)` + `recv_into(buf)`, `buf` zeroed | 0 | 0 | 0 | |

What the table says:

- **Freeing is not erasing.** Every operation that materialises a `bytes` or
  `str` leaves the full plaintext in memory after the object is gone. The
  freed-block count does not fall to zero on its own; it falls only when
  the allocator happens to reuse that block.
- **The "0 after free" for `ba[:]` is a mirage.** The full-length search finds
  nothing, but the tail search finds 16 of the 24 bytes. pymalloc writes its
  free-list pointer into the first word of a freed block — **[source]**
  `Objects/obmalloc.c`: `*(block **)p = lastfree = pool->freeblock;` at
  `v3.8.0`, and `*(pymem_block **)p = lastfree;` in `pymalloc_free` at
  `v3.14.0`. A `bytearray`'s data starts at the block start, so 8 bytes
  are clobbered and the rest survives. `bytes`/`str` keep their payload after a
  header, so they survive whole.
- **Growing a buffer that holds a secret sprays copies.** Thirteen partial
  copies from one `append` loop: each reallocation that moves the buffer frees
  the old one unscrubbed. Size the buffer once; never `+=`, `append`, or
  `extend` it.
- **`json` cannot carry a secret.** `json.loads` takes `str`/`bytes` and returns
  `str`; there is no buffer path. Values on the agent's wire must be raw,
  length-prefixed bytes; JSON is fine for everything that is not a value.
- **`os.environ` is out of Python's reach** — the CRT/OS environment block
  keeps a copy that even the debug hooks do not scrub (last row, last column).
  Irrelevant to the agent if it never sets env vars; relevant to `cred exec`,
  which is outside the agent anyway (premise 9).
- **Zero-copy paths exist**: `memoryview` slicing, `hmac.compare_digest`,
  `socket.sendall` of a buffer and `socket.recv_into` a preallocated buffer
  left nothing behind.

Zeroing itself is reliable at the Python level: `ba[:] = bytes(len(ba))` or
`ctypes.memset(addr, 0, n)`. Python has no dead-store elimination, and a call
through `ctypes` is opaque to the C compiler, so neither can be optimised away.

### Getting the value in: Windows named pipes copy

`socket.AF_UNIX` does not exist on CPython for Windows, and the numeric family
fails at `bind()` with `bad family` **[observed]**, so the agent's Windows
endpoint is a named pipe (premise 5). The stdlib's pipe readers all allocate
`bytes`:

- `multiprocessing.connection.PipeConnection._recv_bytes` reads with
  `_winapi.ReadFile(handle, bsize, overlapped=True)` and then
  `f.write(ov.getbuffer())` into a `BytesIO` — two copies before the caller sees
  anything. `recv_bytes_into` copies out of that. **[source]**, 3.14.0
  `Lib/multiprocessing/connection.py`.
- asyncio's proactor read transport in 3.8 reads with
  `self._loop._proactor.recv(self._sock, 32768)` and feeds a `BufferedProtocol`
  by copying — the source carries the comment "bpo-33694: buffer_updated() has
  currently no fast path". **[source]** `v3.8.0`
  `Lib/asyncio/proactor_events.py`.
- The private `_overlapped.Overlapped.ReadFileInto` does read into a caller
  buffer and exists in `v3.8.0` (`Modules/overlapped.c`; used by
  `IocpProactor.recv_into`). **[source]** It is private API.

So on Windows a copy-free inbound path means **`ctypes` → `kernel32.ReadFile`
into the locked buffer**. That is stdlib (ctypes) and small, but it is the agent
owning its own pipe I/O. On Linux `socket.recv_into(memoryview(buf)[a:b])` is
public and copy-free. **[observed for `socketpair`]**

### Under `-X dev`: freed blocks are scrubbed

"These debug hooks fill dynamically allocated memory blocks with special,
recognizable bit patterns. Newly allocated memory is filled with the byte
`0xCD` (`PYMEM_CLEANBYTE`), freed memory is filled with the byte `0xDD`
(`PYMEM_DEADBYTE`)." "The `PYTHONMALLOC` environment variable can be used to
install debug hooks on a Python compiled in release mode (ex:
`PYTHONMALLOC=debug`)." Release-build support since 3.6. **[documented]**
([C-API: Memory Management](https://docs.python.org/3/c-api/memory.html#debug-hooks-on-the-python-memory-allocators))
The hooks wrap all three domains (raw, mem, object), per the same page's
allocator table. `-X dev` (3.7+) does the same — in the 3.8 docs, "Effect of
the developer mode: … Install debug hooks on memory allocators: see the
`PyMem_SetupDebugHooks` C function" **[documented]**
([`v3.8.0` `Doc/using/cmdline.rst`](https://github.com/python/cpython/blob/v3.8.0/Doc/using/cmdline.rst);
today [devmode](https://docs.python.org/3/library/devmode.html)).

The last column of the table above is the effect: **every Python-allocated
remnant went to zero**, including the realloc spray. **[observed]**

Two practical notes. `-I` implies `-E`, which ignores `PYTHONMALLOC` — the first
attempt here silently ran without hooks **[observed]** — whereas `-X dev`
survives `-I`, and the agent can assert `sys.flags.dev_mode` at startup and
refuse to hold a lease without it. And the hooks cover only Python's
allocators: not the CRT environment block (observed), not memory a C library
`malloc`s for itself, not the C stack, not kernel buffers.

Classification: **best-effort**. It makes freed interpreter copies disappear in
practice; it does not make objects that are still referenced disappear (any
cache, a traceback frame holding a local, a `str` that something kept), and
the spec cannot enumerate every such holder.

## 2. Keeping pages out of the pagefile and swap

**Windows.** "Pages that a process has locked remain in physical memory until
the process unlocks them or terminates. These pages are guaranteed not to be
written to the pagefile while they are locked." "The maximum number of pages
that a process can lock is equal to the number of pages in its minimum working
set minus a small overhead." Larger locks need `SetProcessWorkingSetSize`
first. **[documented]**
([VirtualLock](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock))

Measured, on an `mmap.mmap(-1, n)` buffer (page-aligned, address taken via
`ctypes` `from_buffer`): **[observed]**

    default working set min/max      204800 / 1413120 bytes (50 / 345 pages)
    VirtualLock 4, 64, 128 KiB       ok
    VirtualLock 192 KiB and up       fails, error 1453 ERROR_WORKING_SET_QUOTA
    SetProcessWorkingSetSize(16 MiB, 64 MiB)   ok, unelevated
    VirtualLock 1, 4, 15 MiB         ok

128 KiB is hundreds of secrets; the default is enough, and raising it works
without elevation. (`whoami /priv` lists `SeIncreaseWorkingSetPrivilege` as
present-but-disabled; the call succeeded anyway.)

**Linux.** `mlock`: "the pages are guaranteed to stay in RAM until later
unlocked"; unprivileged processes are limited by `RLIMIT_MEMLOCK`; locks are not
inherited across `fork`. **[documented]**
([mlock(2)](https://man7.org/linux/man-pages/man2/mlock.2.html)) The kernel's
built-in default is `#define MLOCK_LIMIT (8*1024*1024)`, commented "The main
use-cases are (1) preventing sensitive memory from being swapped" **[source]**
([`include/uapi/linux/resource.h`](https://github.com/torvalds/linux/blob/master/include/uapi/linux/resource.h);
older kernels used 64 KiB — distributions and `ulimit -l` override either way).
The stdlib has no `os.mlock`; it is `ctypes` → libc `mlock`.

Classification: **achievable for the canonical buffer only.** Locking pages the
agent allocates is reliable. Locking the interpreter's heap is not: pymalloc
arenas and `malloc` blocks are shared with unrelated objects and move on
reallocation, so a transient `bytes` copy can be paged out before anything
could lock it. Before locking succeeds nothing secret is in the buffer, so the
order (allocate → lock → fill) matters and must be in the spec.

What already reached the pagefile stays there until overwritten. The policy
that clears it at shutdown is `ClearPageFileAtShutdown`, machine-wide and
admin-only; it is `0` on this machine. **[observed]**

## 3. Crash dumps, core dumps, hibernation

**Windows Error Reporting.** `WerRegisterExcludedMemoryBlock` "Marks a memory
block (that is normally included by default in error reports) to be excluded
from the Windows Error Reporting (WER) error report", Windows 10 1703+.
`WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`: "Do not collect heap
information in the event of an application crash or non-response."
**[documented]**
([WerRegisterExcludedMemoryBlock](https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-werregisterexcludedmemoryblock),
[WerSetFlags](https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-wersetflags))
Both are in `kernel32` and both returned `S_OK` via `ctypes` here.
**[observed]**

The limits: an administrator can configure `HKLM\...\Windows Error
Reporting\LocalDumps` for full dumps (`DumpType` 2), globally or per executable,
and "You can make use of the local dump collection even if WER is disabled or
if the user cancels WER reporting. The local dump can be different than the
dump sent to Microsoft." **[documented]**
([Collecting User-Mode Dumps](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps))
Whether LocalDumps honours the excluded-block registration is **[unverified]**
(close it by crashing a registered process with a full LocalDumps key and
searching the `.dmp`). This machine already has per-app LocalDumps keys
installed by third-party software **[observed]** — the mechanism is in real
use. And none of this touches an on-demand dump: Task Manager's "Create memory
dump file", ProcDump or `MiniDumpWriteDump` from another process are just a
same-user read (§4). **Best-effort.**

**Linux core dumps.** `PR_SET_DUMPABLE` with 0: the attribute "determines
whether core dumps are produced", and "Processes that are not dumpable can not
be attached via `ptrace(2)` `PTRACE_ATTACH`". **[documented]**
([PR_SET_DUMPABLE(2const)](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html))
Belt and braces: `MADV_DONTDUMP` (Linux 3.4) "Exclude from a core dump those
pages" ([madvise(2)](https://man7.org/linux/man-pages/man2/madvise.2.html)),
reachable without ctypes as `mmap.madvise(mmap.MADV_DONTDUMP)`, 3.8+
([mmap](https://docs.python.org/3/library/mmap.html)). Do **not** rely on
`resource.setrlimit(RLIMIT_CORE, 0)`: "The RLIMIT_CORE limit is not enforced for
core dumps that are piped to a program", which is how `systemd-coredump` works.
**[documented]** ([core(5)](https://man7.org/linux/man-pages/man5/core.5.html))
`prctl` itself needs `ctypes`. **Achievable** against core dumps.

**Hibernation.** Windows stores "a copy of the system memory" in
`hiberfil.sys` **[documented]**
([disable and re-enable hibernation](https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/disable-and-re-enable-hibernation));
there is no per-process or per-page opt-out, and `VirtualLock` promises only
"not written to the pagefile". On Linux, suspend "will save a copy of the
system's RAM to disk" "regardless of memory locks" **[documented]**
([mlock(2)](https://man7.org/linux/man-pages/man2/mlock.2.html)). The one
exception is `memfd_secret` (Linux 5.14, enabled by default from 6.5):
hibernation is "inhibited for as long as any memfd_secret() descriptions
exist" **[documented]**
([memfd_secret(2)](https://man7.org/linux/man-pages/man2/memfd_secret.2.html)).
It costs: no glibc wrapper (raw `syscall` via ctypes), counted against
`RLIMIT_MEMLOCK`, and "pointers to the region can't be passed to system calls",
so `recv_into` cannot target it — the value must arrive in an ordinary locked
buffer and be copied across. **Impossible on Windows; best-effort on Linux.**
A full-disk-encrypted system disk (BitLocker, LUKS) is what makes pagefile and
hibernation residue unreadable, and that is the user's configuration, not
cred's.

## 4. What a same-user process can read anyway

This bounds everything above: zeroing defends against *later* readers of
leftover memory and files. A reader running *during* the lease gets the value
however carefully it is held.

**Windows, default.** A sibling process of the same user opened the holder with
`PROCESS_VM_READ` and read the secret. **[observed]** This is the documented
model: "the system checks the requested access rights against the DACL in the
process's security descriptor", and the default DACL comes from the creator's
token. **[documented]**
([Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights))

**Windows, hardened.** Three steps, measured in order: **[observed]**

1. Holder sets an **empty DACL** on itself. Sibling's `OpenProcess(VM_READ)`
   fails with error 5 — and its `OpenProcess(WRITE_DAC)` **succeeds**, it
   writes a NULL DACL back, and reads the secret. The owner of an object is
   implicitly granted `READ_CONTROL` and `WRITE_DAC`
   ([Special Identity Groups, OWNER RIGHTS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-special-identities-groups)).
2. Holder adds an ACE for **OWNER RIGHTS (`S-1-3-4`)** granting only
   `SYNCHRONIZE`, which suppresses the implicit owner rights. Sibling is now
   denied `VM_READ`, `WRITE_DAC`, `WRITE_OWNER`, `DUP_HANDLE`,
   `QUERY_LIMITED_INFORMATION` and `TERMINATE`.
3. But the sibling still opened the holder's **main thread** with
   `THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME`. Threads
   have their own security descriptors; redirecting a thread's instruction
   pointer is code execution inside the agent. Each thread's DACL would have to
   be set too, including threads the interpreter starts later. **[unverified]**
   whether that is fully closable from Python.

And above it all: "To open a handle to another process and obtain full access
rights, you must enable the SeDebugPrivilege privilege" **[documented]**, which
any elevated process of an administrator has; and the parent that `CreateProcess`d
the agent already holds a `PROCESS_ALL_ACCESS` handle from before any DACL was
set. **Same-user isolation on Windows is impossible**; the DACL steps are
best-effort friction.

**Linux.** `/proc/<pid>/mem`: "Permission to access this file is governed by a
ptrace access mode PTRACE_MODE_ATTACH_FSCREDS check" **[documented]**
([proc_pid_mem(5)](https://man7.org/linux/man-pages/man5/proc_pid_mem.5.html)).
The check denies access if "the target's dumpable attribute is not 1" and the
caller lacks `CAP_SYS_PTRACE`; Yama's `ptrace_scope` 1 additionally restricts
attach to descendants, 2 to `CAP_SYS_PTRACE`, 3 to nobody **[documented]**
([ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)). So
`PR_SET_DUMPABLE 0` alone shuts out an unprivileged same-user peer from the
memory, whatever `ptrace_scope` is. Root, `sudo gdb`, and anything with
`CAP_SYS_PTRACE` still read it. **Achievable against unprivileged peers.**

**Both.** None of this stops the routes that never touch the agent's memory: a
same-user process can read `CRED_LEASE` out of a consumer's environment and ask
the agent like any consumer (premise 6 already calls same-user the real
boundary), read the consumer's copy, or replace `cred.py` before the next agent
starts.

## 5. Process exit

When a process ends, its private pages return to the OS, and both kernels hand
memory to a new owner zeroed: "Memory allocated by this function is
automatically initialized to zero"
([VirtualAlloc](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc));
`MAP_ANONYMOUS` "contents are initialized to zero"
([mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html)). **[documented]**
So exit is the one destruction that covers *every* in-process copy — freed
blocks, interpreter caches, C stacks, `os.environ` — at once. It does not reach
what already went to the pagefile, a dump, or a hibernation file. **Achievable**,
and it is the strongest claim available.

## What the spec can say

### Claim (achievable)

1. After a lease ends, the agent refuses every read of it.
2. The agent holds each value in one buffer it allocated, locked against paging
   (`VirtualLock` / `mlock`) before the value is written, and overwrites it with
   zeros when the lease ends or is revoked.
3. On Linux, the agent is non-dumpable (`PR_SET_DUMPABLE 0`) and its value
   buffer is `MADV_DONTDUMP`: no core dump of it, and no unprivileged process —
   same user included — can read its memory.
4. When no lease remains, the agent process exits, and the OS reclaims and
   zeroes everything it held.

### Do, but do not promise (best-effort)

- Run the agent under `-X dev` and refuse to start a lease otherwise, so freed
  interpreter blocks are scrubbed.
- Keep values off `str`, `bytes`, `json`, `os.environ`, and never resize a
  buffer holding one; values travel as length-prefixed raw bytes; Windows pipe
  reads via `ctypes` `ReadFile` into the locked buffer.
- On Windows, register the buffer with `WerRegisterExcludedMemoryBlock`, call
  `WerSetFlags(NOHEAP)`, and set a process DACL with an OWNER RIGHTS ACE.
- On Linux ≥ 5.14 where available, `memfd_secret` for hibernation exclusion.

### State as limits (impossible)

- **Wiping is not secrecy during the lease.** Any elevated process, and on
  Windows any same-user process (via thread handles even after DACL
  hardening), can read the value while the agent holds it.
- **Copies outside the agent are not cred's to destroy**: consumers, `cred exec`
  children (premise 9), kernel pipe/socket buffers.
- **Residue on disk is not cred's to destroy**: whatever reached the pagefile or
  swap before locking, hibernation files (Windows always; Linux without
  `memfd_secret`), crash dumps an administrator configured. Full-disk
  encryption is the mitigation, and it is the user's.
- **"Every copy destroyed" cannot be proven for an interpreter.** The spec
  promises the canonical copy and process exit; it does not promise the
  absence of copies it cannot enumerate.

## Appendix: the test worth keeping

If the agent ships, the copy counter is the regression test for claim 2: hold a
lease of a value built byte by byte, serve it twice, revoke, then scan the
agent's own address space (`VirtualQuery` + `ReadProcessMemory` on Windows,
`/proc/self/maps` + `/proc/self/mem` on Linux) and assert **zero** full or
16-byte-tail matches. Without `-X dev` this test fails today on any path that
touches `bytes` — which is exactly what it is for.
