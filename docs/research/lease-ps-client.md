# A PowerShell client against a Python lease agent

Ticket: [Run the PowerShell client against a Python lease agent](https://github.com/mfic/cred/issues/22),
on the map [Leases](https://github.com/mfic/cred/issues/14). It tests what
[Per-user IPC for a lease agent](https://github.com/mfic/cred/issues/16) said
about PowerShell clients, using the framing decided in
[How lease values cross the wire without leaving copies](https://github.com/mfic/cred/issues/25).
Cross-references to those tickets come from the tracker, not from the files here.

Every claim is graded **[observed]** (in a results file here), **[inference]** or
**[unverified]**.

## Host and method

The first line of `results-client.txt` records the run date, the OS and the UI
culture: `2026-12-01 14:35:49Z`, Windows 11 Pro 10.0.26200, `de-DE`. The
PowerShell wrapper messages are German. The results files record the other
values: Windows PowerShell 5.1.26100.9168 (Desktop), PowerShell 7.6.10 (Core),
and Python 3.14.0 for the agent. The agent token was not elevated, at Medium
integrity (`S-1-16-8192`).

Both sides were written for this test:

- `lease-ps-client/agent.py` is a test agent built on ctypes. It serves a
  byte-mode named pipe with #16's restricted descriptor `O:<sid>D:P(A;;GA;;;<sid>)`,
  plus `PIPE_REJECT_REMOTE_CLIENTS` and `FILE_FLAG_FIRST_PIPE_INSTANCE`.
  - Framing follows #25: a 4-byte big-endian length, a UTF-8 JSON header with
    `"v":1`, then exactly the declared raw bytes. Each connection carries one
    request.
  - After reading the header, it calls `ImpersonateNamedPipeClient` and logs the
    client token's impersonation level, user, elevation and integrity, along with
    the client PID. It refuses any client that isn't the same user.
- `lease-ps-client/client.ps1` is one ASCII-only script that runs unchanged on 5.1
  and 7.
  - It connects with `NamedPipeClientStream` and checks the pipe owner against
    the current user before sending anything.
  - It reads with `BinaryReader` in a loop that reads exactly n bytes, and treats
    any short read as failure.
  - It builds the expected values locally from code points, so 5.1's ANSI reading
    of a BOM-less script can't alter them.
  - It logs its own PID, the pipe name, the requested level and its options. The
    `pid` field joins each client line to the agent's `client_pid`.
- `lease-ps-client/run.sh` (`bash run.sh`) runs the non-elevated matrix, writing
  `agent-out.txt` and `client-out.txt`. Those were copied here as
  `results-agent.txt` and `results-client.txt`.
- `lease-ps-client/elev.ps1` holds the elevated cases. Its header gives the agent
  command, which is started first and not elevated. A person then runs the script
  from an elevated prompt. Its output was copied as `results-agent-elevated.txt`
  and `results-client-elevated.txt`.

The test values are synthetic:
- `tok`: `tok-äöü-🔑`, 15 UTF-8 bytes;
- `bin`: bytes 0–255 then `FF FE 00 C3 28`, which isn't valid UTF-8;
- `big`: 700,000 bytes, against 64 KiB pipe buffers.

The user SID in the results files is replaced by `<me>`.

**The elevated results come from an earlier revision of `client.ps1`.** That
revision lacked the `pid`, `pipe`, `naive` and `identity_owner` fields, the
`Default` level and the UTF-8 console setting. The read path it ran is unchanged.
As a result, line 3 of `results-client-elevated.txt` isn't strict JSON: the
console codepage turned the German typographic quotes into bare `"`. Every line
of the non-elevated files parses.

## Results

| Case | PS 5.1 | PS 7 | Agent saw |
|---|---|---|---|
| `read` tok+bin+big, Identification | byte-exact | byte-exact | Identification, same user |
| `create`: client sends all three raw after a length-declaring header | agent's sha256 matches all 3 | same | Identification |
| `slow`: agent sends the raw bytes in 100 kB chunks, 20 ms apart | byte-exact; `big` took 8 reads, 7 of them short | same | Identification |
| `slow` with `-Naive` (one `Read` per value) | **fails**: got 99,724 of 700,000 bytes for `big` | same | write failed, err 232 |
| `read` with `-Naive` | byte-exact (one read was enough) | same | Identification |
| `short`: agent declares lengths, sends 1000 bytes less, closes | **fails**: `short read: got 699000 of 700000 bytes` | same | sent 699,276 of 700,276 |
| `version`: client sends `"v":2` | refused with the agent's version message | same | refused |
| Constructor without a level argument | byte-exact | byte-exact | **Impersonation** |
| Level `None` | byte-exact | byte-exact | **Impersonation** |
| Level `Anonymous` | refused by agent | refused by agent | `OpenThreadToken` error 1347 |
| Level `Impersonation` | byte-exact | byte-exact | Impersonation |
| PS 7 `CurrentUserOnly`, non-elevated | n/a | byte-exact | Identification |
| Owner check on `\\.\pipe\InitShutdown` and `srvsvc` | refused before sending: owners `S-1-5-32-544`, `S-1-5-18` | same | not our agent |
| PS 7 `CurrentUserOnly` on those two pipes | n/a | `Connect` throws "not owned by the current user" | not our agent |
| **Elevated client**, Identification | byte-exact | byte-exact | same user SID, `elevated: 1`, `S-1-16-12288` |
| **Elevated** PS 7 with `CurrentUserOnly` | n/a | `Connect` throws "not owned by the current user" | a connection with no header (EOF) |

Each row is **[observed]** in the results files.

## What this shows

1. **A PowerShell client can be written to #25's framing on both versions
   [observed].** On 5.1 and 7 the client connected in byte mode (`ReadMode`
   reports `Byte`) and wrote the length-prefixed header. It read raw values into
   a `byte[]` byte-exact, including the emoji and the non-UTF-8 value. It also
   sent raw values that the agent received intact. It used only `System.IO.Pipes`,
   `BinaryReader` and the built-in JSON cmdlets. **The limit:** the same author
   wrote both the agent and the client from #25's text, so this shows the framing
   can be implemented in PowerShell. It doesn't show that the real lease agent
   matches. Only `read` and `create` were exercised.
2. **The exact-n read loop is needed [observed].** Against the chunked agent, a
   single `Read` returned 99,724 of 700,000 bytes. The loop needed 8 reads and got
   all of it. Against the agent that wrote everything at once, a single read was
   enough, so a test that only uses one large write would not catch a missing loop.
3. **A short read is caught [observed].** When the agent closed 1000 bytes early,
   the client threw and output no value.
4. **The owner check works on 5.1 and 7 [observed].**
   - 5.1 has no `CurrentUserOnly`, and there `GetAccessControl().GetOwner()`
     returned the agent's SID from the restricted descriptor. On 7,
     `PipesAclExtensions.GetAccessControl` did the same.
   - On two system pipes it returned `S-1-5-32-544` and `S-1-5-18`, and the
     client refused before sending. Those owners weren't cross-checked with
     another tool.
   - **[inference]** A pipe squatted by another user would be refused the same
     way, as an owner that isn't the current user. That wasn't simulated.
5. **The .NET default puts Impersonation on the wire [observed].** The
   constructor without a level, and explicit `None`, both reached the agent as
   **Impersonation**, on both versions. That answers #16's open question.
   - **[inference]** Microsoft documents Impersonation as the level at which a
     server can act as the client. A squatter receiving a default-level connection
     could therefore act as the user. Clients should pass `Identification`, which
     the agent saw as Identification. No impersonated action was performed here.
   - With `Anonymous`, the agent could not open a token (error 1347) and refused.
6. **Elevation [observed, one host, one attempt each].**
   - An elevated 5.1 or 7 client of the same user reached the non-elevated agent
     and read byte-exact. The agent's same-user check passed it, and the agent
     could see `elevated: 1` and High integrity.
   - PS 7 with `CurrentUserOnly` refused the same agent at connect with "not
     owned by the current user", although the client's user SID matched the pipe
     owner. **Why wasn't established.** The .NET check might compare the token's
     owner, or its elevation, rather than its user. The `identity_owner` field
     now logged by `client.ps1` would show which, but it wasn't run elevated.
   - On this host, then, choosing `CurrentUserOnly` meant an elevated PS 7 client
     could not reach a non-elevated agent. The manual owner check allowed it.

## Not measured

- An elevated agent with a non-elevated client.
- A squatter of another user. System pipes stood in for one.
- Whether a default-level connection actually lets a server act as the client.
- `GetNamedPipeServerProcessId` from PowerShell.
- PS 7 on Linux, over `UnixDomainSocketEndPoint`.
- Concurrency. The agent served one connection at a time.
- Copies in the PowerShell process. The client holds values in ordinary `byte[]`,
  which is the client-side limit #25 states.
- Other Windows builds and .NET Framework versions.
