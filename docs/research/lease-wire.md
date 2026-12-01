# Measurements for the lease wire format: copies, `-X dev`, and cancelling a transfer

Evidence for [#25](https://github.com/mfic/cred/issues/25), part of the leases
map ([#14](https://github.com/mfic/cred/issues/14)). It builds on
[#16](https://github.com/mfic/cred/issues/16) (`docs/research/lease-agent-ipc.md`
on `research/lease-agent-ipc`) and [#15](https://github.com/mfic/cred/issues/15)
(`docs/research/memory-wiping.md` on `research/memory-wiping`).

The decisions themselves are recorded in the resolution comment on #25. This
file holds only what was measured, and every number in it comes from a file in
`lease-wire/`. Those files were produced on 2026-12-01 by the scripts committed
beside them, unchanged since the runs except that line endings were normalised to LF on commit
(sha256 prefixes of the committed files: `cancel_probe.py` 7c0cb7f07a908a32,
`linux_probe.py` 5eaf416719e026f1, `startup_probe.py` 62fe4b4cf48c9dc5, `wire_probe.py` a0cc0e1aa6f4cbae). The commands were:
`python -I wire_probe.py` and `python -I -X dev wire_probe.py`, three runs each,
and the same again with `PROBE_SHORT=1`; `python -I startup_probe.py`;
`python -I -u cancel_probe.py` and `python -I -u cancel_probe.py disconnect`; and
in WSL `python3 -I [-X dev] linux_probe.py scan`, three runs each, then
`python3 -I linux_probe.py cancel`. Cross-references to other tickets come from
the tracker, not from these files. Claims are graded **[observed]** (with the results file),
**[inference]** (a reading of observed results, with its reasoning), or
**[unverified]**.

## Hosts

From the header line of each results file:

| | |
|---|---|
| Windows | Windows 10.0.26200, AMD64, `IsUserAnAdmin=0`, CPython 3.14.0 |
| Linux | WSL2 Ubuntu 24.04.4 LTS, x86_64, kernel 6.18.58.1-microsoft-standard-WSL2, uid 1000, `ulimit -l` 65536 KiB, CPython 3.12.3 |

Linux here means a WSL2 kernel, so nothing in this file speaks to `logind` or
logout, which stay with #24.

## 1. Value in and out of a locked buffer: copies in the server

`wire_probe.py` (Windows) and `linux_probe.py scan` (Linux) work the same way.

1. A separate client process sends a JSON header, then a 343-byte value, over a
   byte-mode named pipe (Windows) or an `AF_UNIX` stream socket (Linux). The
   Windows pipe is created with a NULL security descriptor (the default DACL),
   not #16's restricted one. The Linux socket lives in a `tempfile.mkdtemp()`
   directory, whose mode wasn't recorded.
2. The server reads the value straight into a page-locked `mmap`: ctypes
   `ReadFile` at an address on Windows, `recv_into(memoryview)` on Linux.
3. It serves the value 2,000 times from that buffer, with `WriteFile` or
   `sendall(memoryview)`.
4. It zeroes the buffer.
5. After each step it scans its own readable user-space regions for the value.

The scan skips the locked buffer, its own scan buffer and the two needles it
searches with. One of those needles is itself a plaintext `bytearray` built
byte by byte. It also skips regions over 64 MiB on Windows and over 128 MiB on
Linux.

Copies found, as [full match, match of the value minus its first 8 bytes], three
runs per cell, all three identical **[observed]** (`results-windows-wire.txt`,
`results-linux.txt`):

| Step | Windows default | Windows `-X dev` | Linux default | Linux `-X dev` |
|---|---|---|---|---|
| After load | 0, 0 | 0, 0 | 0, 0 | 0, 0 |
| After 2,000 serves | 0, 0 | 0, 0 | 0, 0 | 0, 0 |
| After zeroing | 0, 0 | 0, 0 | 0, 0 | 0, 0 |
| Control: `bytes()` copy, live | 1, 1 | 1, 1 | 1, 1 | 1, 1 |
| Control: same copy, freed | 1, 1 | 0, 0 | 1, 1 | 0, 0 |
| Control (Windows only): freed copy, then canonical buffer zeroed | 1, 1 | 0, 0 | not run | not run |

Every client read the value back byte for byte (`client_rc` 0).

What this shows. The scanner can find a live copy, and a freed copy by default,
and the freed copy is gone under `-X dev`. On Windows (not run on Linux),
zeroing the canonical buffer left the freed copy in place. Against that, the ReadFile/recv_into path left no copy
the scanner could find, in either mode.

What it does not show. The scan covers the server's user space only, not kernel
pipe or socket buffers, the client process, swap or the pagefile. A zero count
means nothing was found there by this scanner. It doesn't prove there's no copy
anywhere.

**[inference]** The path's code never builds a Python object from the value
(only addresses and memoryviews reach it), so there's no freed object for
`-X dev` to scrub. That fits the same zero count in both modes. `-X dev` is a
safety net for a future mistake.

### With a 43-byte value the freed-copy control reads 0

`results-windows-wire-43byte.txt` (`PROBE_SHORT=1`) **[observed]**: with a
43-byte value, the freed-copy control reads **0, 0 even without `-X dev`**, three
runs out of three, while the live control still reads 1, 1. Whether the freed
copy was overwritten before the scan or survived unseen wasn't investigated.
Either way, at that size the control can't show the scanner's ability to see a
freed copy, which is why §1 uses 343 bytes. Any copy-count regression test needs
a positive freed-copy control in the same run, at the size it tests, that
actually reads non-zero.

## 2. Cost of `-X dev`

**[observed]** Windows (`results-windows-wire.txt`, `results-windows-startup.txt`):

| | default | `-X dev` |
|---|---|---|
| Time per read, 2,000 round trips, first read excluded, client not under `-X dev` | 38.3 / 43.1 / 39.4 µs | 44.6 / 42.3 / 41.7 µs |
| Working set before the first scan | 20.46–20.50 MiB | 21.77–22.35 MiB |
| Cold start, `import ctypes, json, mmap, socket, threading`, 10 samples | median 165.7 ms, range 155.9–192.9 | median 177.6 ms, range 138.4–244.0 |

**[observed]** Linux (`results-linux.txt`). Time per read (first read
included, so not comparable with Windows): 90.8 / 95.0 / 86.1 µs by default,
79.9 / 138.7 / 85.3 µs under `-X dev`.

Reading. The memory cost is consistent: the mean working set is 1.49 MiB higher
under `-X dev` (1.66 MiB in the 43-byte runs). Per-read time and startup
overlap between modes in three, or ten, samples per cell. That's too few to
state a per-read or startup cost beyond "no large one seen".

(The medians in the table are computed from the 10 samples in
`results-windows-startup.txt`. The file's own "median" column prints the upper
median, `sorted(ts)[5]`.)

**[observed]** `results-linux-xdev-stderr.txt` holds the full stderr of the
three Linux `-X dev` runs. It contains only `ResourceWarning: unclosed
<socket.socket … laddr=/tmp/…/s>`, for sockets the probe itself never closes,
and nothing from the value. This shows `-X dev` turns such slips into stderr
output. Whether the real agent would emit any is unknown.

## 3. Expiry during a transfer

`cancel_probe.py` (Windows) and `linux_probe.py cancel` (Linux) set up the same
situation each time:

1. A worker thread transfers a buffer: 256 KiB on Windows, 4 MiB on Linux.
2. In write cases, the client takes the first 64 KiB, then stops reading, so the
   worker blocks. In read cases, the client sends part of the data, then stops
   sending.
3. The main thread cancels the I/O, waits for the worker to return, and only then
   zeroes the buffer and releases the client.

The value has no zero byte, so any zero the client receives means it got
zeroed memory.

"Blocked" cases cancel 50 ms after connecting. "Race" cases cancel 0–1 ms after
connecting. On Windows the cancel repeats after each `join(0.005)` until the
worker returns, and each attempt's time, return value and last error are logged.

Results **[observed]** (`results-windows-cancel.txt`, `results-linux.txt`).
Every row has 0 stuck workers and 0 zero bytes received. "Client got" applies
to write cases only.

| Case | Method | n | Worker saw | Slowest return | Runs needing a 2nd cancel | Client got |
|---|---|---|---|---|---|---|
| Win write, blocked | `CancelSynchronousIo` | 5 | error 995 | 0.31 ms | 0 | ≤ 64 KiB (the prefetch), then end |
| Win write, blocked | `CancelIoEx` | 5 | error 995 | 0.30 ms | 0 | ≤ 64 KiB (the prefetch), then end |
| Win read, blocked | `CancelSynchronousIo` | 5 | error 995 | 0.26 ms | 0 | |
| Win read, blocked | `CancelIoEx` | 5 | error 995 | 0.41 ms | 0 | |
| Win write, race | `CancelSynchronousIo` | 200 | error 995 | 1.49 ms | 0 | ≤ 64 KiB (the prefetch), then end |
| Win write, race | `CancelIoEx` | 200 | error 995 | 0.42 ms | 0 | ≤ 64 KiB (the prefetch), then end |
| Win read, race | `CancelSynchronousIo` | 200 | error 995 | 18.11 ms | **2** | |
| Win read, race | `CancelIoEx` | 200 | error 995 | 10.57 ms | **1** | |
| Linux write, blocked | `shutdown(SHUT_RDWR)` | 5 | `BrokenPipeError` | 0.25 ms | (single call) | ≤ 214 KiB correct prefix, then end |
| Linux read, blocked | `shutdown(SHUT_RDWR)` | 5 | `EOFError` (recv 0) | 0.29 ms | (single call) | |
| Linux write, race | `shutdown(SHUT_RDWR)` | 200 | `BrokenPipeError` | 1.31 ms | (single call) | ≤ 250 KiB correct prefix, then end |
| Linux read, race | `shutdown(SHUT_RDWR)` | 200 | `EOFError` (recv 0) | 0.39 ms | (single call) | |

Error 995 is `ERROR_OPERATION_ABORTED`. The Linux probe calls `shutdown` once
and doesn't count attempts. Every Linux worker returned after that single call.

**A Windows cancel can miss [observed].** In all three runs that needed a
second cancel, the logged first attempt returned FALSE with error 1168
(`ERROR_NOT_FOUND`). The second returned TRUE 10.4–17.9 ms after the loop
started, and the worker then returned. **[inference]** Most of that delay is
probably the wait between attempts: the probe waits with `join(0.005)`, and the
file's header measures a related call, `Event.wait(0.005)`, at a median of
15.5 ms on this host. The log doesn't separate wait time from call time.
**[inference]** The first cancel most likely found no pending I/O because the
worker hadn't entered `ReadFile` yet. It entered afterwards, blocked, and the
repeat released it. Either way, one cancel was not always enough, so on Windows
the cancel has to repeat until the worker returns. **[unverified]** An "ended"
flag checked before each I/O call should narrow the window. It wasn't
implemented in the probe.

**Negative control: zero first, release the client, cancel later [observed].**

- **Linux** (`write-blocked-WRONG-ORDER`): the client received 19,838,656 zero
  bytes across 5 runs, delivered as if they were the value. The worker finished
  sending the zeroed buffer before the late `shutdown`. Zeroing before the
  transfer has stopped hands the reader zeros.
- **Windows** (`order: wrong`, `CancelIoEx`, 5 runs, one configuration): the
  client received the **full 256 KiB, with no zero bytes**. The buffer was zeroed
  50 ms after connecting, the point at which the correct-order runs found the
  worker blocked in `WriteFile`. Whether this run's worker was blocked at that
  moment wasn't logged. The worker then finished on its own, so no cancel was
  ever issued (`attempts_max` 0). **[inference]** The data delivered after the
  zero was most likely held somewhere other than the caller's buffer. In this
  configuration, zeroing without cancelling did not stop the old value reaching
  the reader. With the cancel (the correct-order rows), the client got only the
  64 KiB it took before stalling.

What the controls show. On Linux, zeroing before the transfer is stopped hands
the reader zeros. On Windows, in the one configuration tried, not cancelling let
the full value through after the zero. Neither control showed that zeroing
before the worker returns causes harm on Windows. The order chosen (cancel,
wait, then zero) avoids both observed failures. Other ways to stop a Windows
transfer, such as closing the handle first, weren't tried.

**`DisconnectNamedPipe` hangs [observed].** `results-windows-disconnect.txt`:
called while the worker is blocked in `WriteFile` on the same handle, it
didn't return within 10 seconds. The faulthandler dump shows the main thread
inside `DisconnectNamedPipe` (`cancel_probe.py` line 120), the worker inside
`WriteFile` (line 56), and the client waiting (line 77). One run. Treat it as
"must not be called while I/O on that handle may be pending".

**Handle lifetime.** `cancel_probe.py` closes the pipe handle only after the
worker has returned, so a repeated cancel can't touch a closed or reused
handle. This is a property of the probe's code, not something measured.

## Unverified

- **The restricted user-only DACL from #16.** The Windows pipes here used the
  default DACL, and the Linux socket's directory mode wasn't recorded.
- **PowerShell clients** (#22).
- **Many concurrent connections**, one thread each. Every run here had one
  worker at a time.
- **Copy scans for values over 343 bytes**, or for a multi-entry lease in one
  buffer. §3's large transfers checked delivered bytes, not copies.
- **`-X dev` on Python 3.8**, the floor.
- **Kernel buffers, the client process, swap and the pagefile.** No scan reaches
  them.
