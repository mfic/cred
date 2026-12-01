# PowerShell lease-agent client for the interop check. Runs unchanged on PS 5.1 and 7.
# ASCII only on purpose: PS 5.1 reads a BOM-less .ps1 as ANSI, so non-ASCII test
# values are built from code points.
#
# Cases:
#   read     read tok, bin, big; check each byte-exact against local expectations
#   create   send tok, bin, big raw after a header that declares their lengths
#   slow     agent sends the raw bytes in 100 kB chunks 20 ms apart: the read loop must reassemble
#   short    agent declares lengths, sends 1000 bytes less, closes: must FAIL
#   version  send "v":2: must be refused
#   foreign  connect to someone else's pipe and run only the owner check: must refuse
# -Level Default uses the constructor without a level argument.
# -Naive replaces the exact-n loop with one Read per value (negative control for the loop).
param(
    [Parameter(Mandatory)][string]$Pipe,
    [ValidateSet('read', 'create', 'slow', 'short', 'version', 'foreign')][string]$Case = 'read',
    [ValidateSet('Default', 'None', 'Anonymous', 'Identification', 'Impersonation', 'Delegation')][string]$Level = 'Identification',
    [switch]$CurrentUserOnly,
    [switch]$Naive
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)  # results stay valid UTF-8 JSON
Set-StrictMode -Version 2

function New-Expected {
    $tok = [Text.Encoding]::UTF8.GetBytes('tok-' + [char]0xE4 + [char]0xF6 + [char]0xFC + '-' + [char]::ConvertFromUtf32(0x1F511))
    $bin = New-Object byte[] 261
    for ($i = 0; $i -lt 256; $i++) { $bin[$i] = [byte]$i }
    $bin[256] = 0xFF; $bin[257] = 0xFE; $bin[258] = 0x00; $bin[259] = 0xC3; $bin[260] = 0x28
    $big = New-Object byte[] 700000
    for ($i = 0; $i -lt 700000; $i++) { $big[$i] = [byte](($i * 37 + 11) % 251) }
    return @{ tok = $tok; bin = $bin; big = $big }
}

function Get-Hex([byte[]]$b) {
    $sha = [Security.Cryptography.SHA256]::Create()
    return ([BitConverter]::ToString($sha.ComputeHash($b)) -replace '-', '').ToLower()
}

# Read exactly $n bytes. BinaryReader.Read may return fewer than asked; 0 means the
# agent closed. A short read is a failure, never a partial value.
function Read-Exact([IO.BinaryReader]$br, [int]$n) {
    $buf = New-Object byte[] $n
    $got = 0; $calls = 0; $partial = 0
    while ($got -lt $n) {
        $r = $br.Read($buf, $got, $n - $got)
        $calls++
        if ($r -le 0) { throw "short read: got $got of $n bytes" }
        if ($r -lt ($n - $got)) { $partial++ }
        $got += $r
    }
    return @{ buf = $buf; calls = $calls; partial = $partial }
}

function Send-Msg([IO.Stream]$s, [string]$json, [byte[]]$raw) {
    $j = [Text.UTF8Encoding]::new($false).GetBytes($json)
    $len = [byte[]]@((($j.Length -shr 24) -band 0xFF), (($j.Length -shr 16) -band 0xFF), (($j.Length -shr 8) -band 0xFF), ($j.Length -band 0xFF))
    $s.Write($len, 0, 4)
    $s.Write($j, 0, $j.Length)
    if ($raw) { $s.Write($raw, 0, $raw.Length) }
    $s.Flush()
}

function Read-Header([IO.BinaryReader]$br) {
    $l = (Read-Exact $br 4).buf
    $n = ([int]$l[0] -shl 24) -bor ([int]$l[1] -shl 16) -bor ([int]$l[2] -shl 8) -bor [int]$l[3]
    if ($n -gt 65536) { throw "header claims $n bytes, over the 64 KiB cap" }
    $h = (Read-Exact $br $n).buf
    return ([Text.Encoding]::UTF8.GetString($h) | ConvertFrom-Json)
}

function Get-PipeOwner($c) {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $acl = [System.IO.Pipes.PipesAclExtensions]::GetAccessControl($c)
    } else {
        $acl = $c.GetAccessControl()
    }
    return $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$out = [ordered]@{
    ps = $PSVersionTable.PSVersion.ToString(); edition = $PSVersionTable.PSEdition
    pid = $PID; pipe = $Pipe; case = $Case; level = $Level; current_user_only = [bool]$CurrentUserOnly; naive = [bool]$Naive
    identity_owner = $me.Owner.Value
    client_admin_role = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    ok = $false
}
$opts = [IO.Pipes.PipeOptions]::None
if ($CurrentUserOnly) { $opts = [IO.Pipes.PipeOptions]::CurrentUserOnly }
if ($Level -eq 'Default') {
    $c = New-Object IO.Pipes.NamedPipeClientStream('.', $Pipe, [IO.Pipes.PipeDirection]::InOut)
} else {
    $c = New-Object IO.Pipes.NamedPipeClientStream('.', $Pipe, [IO.Pipes.PipeDirection]::InOut, $opts,
        [Security.Principal.TokenImpersonationLevel]::$Level)
}
try {
    $c.Connect(5000)
    $out.read_mode = [string]$c.ReadMode
    # Server-owner check before anything is sent (5.1 has no CurrentUserOnly).
    $owner = Get-PipeOwner $c
    $out.owner = $owner
    $out.owner_is_me = ($owner -eq $me.User.Value)
    if (-not $out.owner_is_me) { throw "pipe owner $owner is not the current user; refusing" }
    if ($Case -eq 'foreign') { $out.ok = $true; return }

    $exp = New-Expected
    $br = New-Object IO.BinaryReader($c)
    $names = @('tok', 'bin', 'big')
    switch ($Case) {
        'version' {
            Send-Msg $c '{"v":2,"op":"read","handle":"credlease_test","names":["tok"]}' $null
            $rep = Read-Header $br
            $out.reply = $rep
            $out.ok = (-not $rep.ok)
        }
        'create' {
            $fields = @($names | ForEach-Object { [ordered]@{ field = $_; len = $exp[$_].Length } })
            $hdr = [ordered]@{ v = 1; op = 'create'; fields = $fields } | ConvertTo-Json -Compress -Depth 4
            $ms = New-Object IO.MemoryStream
            foreach ($x in $names) { $ms.Write($exp[$x], 0, $exp[$x].Length) }
            Send-Msg $c $hdr $ms.ToArray()
            $rep = Read-Header $br
            $match = [ordered]@{}
            foreach ($x in $names) { $match[$x] = ($rep.sha256.$x -eq (Get-Hex $exp[$x])) }
            $out.agent_hash_matches = $match
            $out.ok = [bool]($rep.ok -and -not ($match.Values -contains $false))
        }
        default {
            $test = ''
            if ($Case -in 'short', 'slow') { $test = ',"test":"' + $Case + '"' }
            Send-Msg $c ('{"v":1,"op":"read","handle":"credlease_test","names":["tok","bin","big"]' + $test + '}') $null
            $rep = Read-Header $br
            if (-not $rep.ok) { throw "agent refused: $($rep.error)" }
            $res = [ordered]@{}
            foreach ($f in $rep.fields) {
                if ($Naive) {
                    $nb = New-Object byte[] ([int]$f.len)
                    $got = $br.Read($nb, 0, $nb.Length)
                    if ($got -lt $nb.Length) { throw "naive single Read: got $got of $($nb.Length) bytes for $($f.field)" }
                    $r = @{ buf = $nb; calls = 1; partial = 0 }
                } else {
                    $r = Read-Exact $br ([int]$f.len)
                }
                $e = $exp[$f.field]
                $res[$f.field] = [ordered]@{
                    len = $r.buf.Length; exact = ((Get-Hex $r.buf) -eq (Get-Hex $e)) -and ($r.buf.Length -eq $e.Length)
                    read_calls = $r.calls; short_returns = $r.partial
                }
            }
            $out.values = $res
            $out.ok = -not ($res.Values | Where-Object { -not $_.exact })
        }
    }
} catch {
    $out.error = $_.Exception.Message
} finally {
    $c.Dispose()
    $out | ConvertTo-Json -Compress -Depth 5
}
