#requires -Version 5.1
<#
    1Password tests -- the age key held in 1Password instead of on disk.

    The properties that matter: after `cred key protect --1password` no file
    under the cred home holds the key, the key never appeared on any command
    line, both implementations read the same pointer file, and a 1Password that
    will not answer gets a refusal that says what to do about it.

    Runs against tests/fake_op.py, never a real account: a test that wrote to
    someone's vault would be a test nobody could run.
#>

BeforeDiscovery {
    $script:HasAge = [bool](Get-Command age -ErrorAction SilentlyContinue) -or
                     (Test-Path "$env:LOCALAPPDATA\Microsoft\WinGet\Links\age.exe")
    $py = Get-Command python -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command python3 -ErrorAction SilentlyContinue }
    $script:HasPython = [bool]$py
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:RepoRoot 'src\Cred\Cred.psd1') -Force

    $script:PyExe = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $script:PyExe) { $script:PyExe = (Get-Command python3 -ErrorAction SilentlyContinue).Source }
    $script:PyCli = Join-Path $script:RepoRoot 'python\cred.py'

    $script:Sandbox = Join-Path ([System.IO.Path]::GetTempPath()) "cred1p-$([guid]::NewGuid().ToString('N'))"
    $null = New-Item -ItemType Directory -Path $script:Sandbox -Force

    # The fake op, launched the way a real one would be: an executable file
    # named by CRED_OP_PATH.
    $fake = Join-Path $script:RepoRoot 'tests\fake_op.py'
    $onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or
                 [bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue)
    if ($onWindows) {
        $script:FakeOp = Join-Path $script:Sandbox 'op.cmd'
        [System.IO.File]::WriteAllText($script:FakeOp, "@`"$($script:PyExe)`" `"$fake`" %*`r`n")
    }
    else {
        $script:FakeOp = Join-Path $script:Sandbox 'op'
        [System.IO.File]::WriteAllText($script:FakeOp, "#!/bin/sh`nexec '$($script:PyExe)' '$fake' `"`$@`"`n")
        & chmod +x $script:FakeOp
    }
    $script:OpDb  = Join-Path $script:Sandbox 'op-db.json'
    $script:OpLog = Join-Path $script:Sandbox 'op-argv.log'

    function Invoke-Cli {
        <#
            Run either CLI as a separate process with a given cred home, the
            fake op on CRED_OP_PATH, and byte-exact UTF-8 both ways.
        #>
        param([ValidateSet('py', 'ps')][string]$Impl, [string[]]$CliArgs,
              [string]$CredHome, [string]$StdIn, [string]$WorkingDirectory,
              [hashtable]$Environment = @{})

        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError  = $true
        $psi.RedirectStandardInput  = $true
        $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $psi.StandardErrorEncoding  = [System.Text.UTF8Encoding]::new($false)
        if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
        $psi.EnvironmentVariables['CRED_HOME']        = $CredHome
        $psi.EnvironmentVariables['CRED_OP_PATH']     = $script:FakeOp
        $psi.EnvironmentVariables['FAKE_OP_DB']       = $script:OpDb
        $psi.EnvironmentVariables['FAKE_OP_ARGV_LOG'] = $script:OpLog
        $psi.EnvironmentVariables['PYTHONIOENCODING'] = 'utf-8'
        foreach ($k in 'CRED_PROJECT', 'CRED_IDENTITY_FILE', 'FAKE_OP_FAIL') {
            $psi.EnvironmentVariables.Remove($k) | Out-Null
        }
        foreach ($k in $Environment.Keys) { $psi.EnvironmentVariables[$k] = $Environment[$k] }

        $lead = @(if ($Impl -eq 'py') {
            $psi.FileName = $script:PyExe
            @($script:PyCli)
        }
        else {
            $psi.FileName = (Get-Process -Id $PID).Path
            @('-NoProfile', '-NonInteractive', '-File', (Join-Path $script:RepoRoot 'bin\cred-ps.ps1'))
        })
        $quoted = $lead + $CliArgs |
                  ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
        $psi.Arguments = $quoted -join ' '

        $p = [System.Diagnostics.Process]::Start($psi)
        if ($StdIn) {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($StdIn)
            $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
            $p.StandardInput.BaseStream.Flush()
        }
        $p.StandardInput.Close()
        $out = $p.StandardOutput.ReadToEnd()
        $err = $p.StandardError.ReadToEnd()
        $p.WaitForExit()
        $code = $p.ExitCode
        $p.Dispose()
        [pscustomobject]@{ StdOut = $out; StdErr = $err; ExitCode = $code }
    }

    function New-Home {
        <# A cred home with a key and one project holding one value. #>
        param([string]$Name, [ValidateSet('py', 'ps')][string]$Impl)
        $h    = Join-Path $script:Sandbox "$Name-home"
        $proj = Join-Path $script:Sandbox "$Name-proj"
        $null = New-Item -ItemType Directory -Path $proj -Force
        $null = Invoke-Cli $Impl @('keygen') -CredHome $h
        $null = Invoke-Cli $Impl @('init', $Name) -CredHome $h -WorkingDirectory $proj
        $null = Invoke-Cli $Impl @('add', "$Name/before", '--stdin') -CredHome $h `
                           -StdIn 'set-before-1password ünï ☃' -WorkingDirectory $proj
        [pscustomobject]@{ Home = $h; Proj = $proj; Name = $Name }
    }

    function Get-Pointer {
        param([string]$CredHome)
        Get-Content -LiteralPath (Join-Path $CredHome 'identity.wrapped.json') -Raw | ConvertFrom-Json
    }

    function Assert-NoKeyOnDisk {
        param([string]$CredHome)
        foreach ($f in (Get-ChildItem -LiteralPath $CredHome -Recurse -File -Force)) {
            [System.IO.File]::ReadAllText($f.FullName) | Should -Not -Match 'AGE-SECRET-KEY-'
        }
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Sandbox -Recurse -Force -ErrorAction SilentlyContinue
}

Describe '<_> cred key protect --1password' -ForEach @('py', 'ps') -Skip:(-not ($script:HasAge -and $script:HasPython)) {

    BeforeAll {
        $script:Impl  = $_
        $script:Other = if ($_ -eq 'py') { 'ps' } else { 'py' }
        $script:T = New-Home -Name "op$_" -Impl $_
        # Only the key line goes to 1Password; age-keygen's comments stay behind.
        $script:KeyBefore = @((Get-Content -LiteralPath (Join-Path $script:T.Home 'identity.txt')) -match '^AGE-SECRET-KEY-')[0]
        $script:PubBefore = (Invoke-Cli $_ @('keygen', '--show') -CredHome $script:T.Home).StdOut.Trim()
    }

    It 'moves the key into 1Password and leaves only a pointer behind' {
        $r = Invoke-Cli $script:Impl @('key', 'protect', '--1password', '--vault', 'Dev') -CredHome $script:T.Home
        $r.ExitCode | Should -Be 0 -Because $r.StdErr
        $r.StdOut   | Should -Match '1password'

        $ptr = Get-Pointer $script:T.Home
        $ptr.format     | Should -Be 'cred-identity'
        $ptr.protection | Should -Be '1password'
        $ptr.ref        | Should -Match '^op://[^/]+/[^/]+/password$'
        Test-Path -LiteralPath (Join-Path $script:T.Home 'identity.txt') | Should -BeFalse
        Assert-NoKeyOnDisk $script:T.Home
    }

    It 'never puts the key on a command line' {
        Get-Content -LiteralPath $script:OpLog -Raw | Should -Not -Match 'AGE-SECRET-KEY-'
    }

    It 'stored the key exactly, with the public key alongside it' {
        $db   = Get-Content -LiteralPath $script:OpDb -Raw | ConvertFrom-Json
        $item = @($db.items | Where-Object { $_.vault.name -eq 'Dev' })[-1]
        $pw   = @($item.fields | Where-Object { $_.id -eq 'password' })[0]
        $pw.value | Should -BeExactly $script:KeyBefore
        $notes = @($item.fields | Where-Object { $_.id -eq 'notesPlain' })[0]
        $notes.value | Should -Match ([regex]::Escape($script:PubBefore))
    }

    It 'keeps the public key identical' {
        (Invoke-Cli $script:Impl @('keygen', '--show') -CredHome $script:T.Home).StdOut.Trim() |
            Should -BeExactly $script:PubBefore
    }

    It 'reads what was written before, from both implementations' {
        foreach ($impl in $script:Impl, $script:Other) {
            $r = Invoke-Cli $impl @('get', "$($script:T.Name)/before") -CredHome $script:T.Home -WorkingDirectory $script:T.Proj
            $r.ExitCode | Should -Be 0 -Because "$impl $($r.StdErr)"
            $r.StdOut.TrimEnd() | Should -BeExactly 'set-before-1password ünï ☃'
        }
    }

    It 'still writes' {
        $r = Invoke-Cli $script:Impl @('add', "$($script:T.Name)/after", '--stdin') -CredHome $script:T.Home `
                        -StdIn 'set-while-in-1password' -WorkingDirectory $script:T.Proj
        $r.ExitCode | Should -Be 0 -Because $r.StdErr
        (Invoke-Cli $script:Other @('get', "$($script:T.Name)/after") -CredHome $script:T.Home -WorkingDirectory $script:T.Proj).StdOut.TrimEnd() |
            Should -BeExactly 'set-while-in-1password'
    }

    It 'says how the key is held' {
        (Invoke-Cli $script:Impl @('key') -CredHome $script:T.Home).StdOut | Should -Match 'protection\s+1password'
    }

    It 'is idempotent' {
        $r = Invoke-Cli $script:Impl @('key', 'protect', '--1password') -CredHome $script:T.Home
        $r.ExitCode | Should -Be 0
        $r.StdOut   | Should -Match 'already'
    }

    It 'refuses with advice when 1Password will not answer' {
        $r = Invoke-Cli $script:Impl @('get', "$($script:T.Name)/before") -CredHome $script:T.Home `
                        -WorkingDirectory $script:T.Proj -Environment @{ FAKE_OP_FAIL = 'account is not signed in' }
        $r.ExitCode | Should -Be 4
        $r.StdErr   | Should -Match 'account is not signed in'
        $r.StdErr   | Should -Match 'OP_SERVICE_ACCOUNT_TOKEN'
    }

    It 'brings the key back to a local file' {
        $r = Invoke-Cli $script:Impl @('key', 'unprotect') -CredHome $script:T.Home
        $r.ExitCode | Should -Be 0 -Because $r.StdErr
        Test-Path -LiteralPath (Join-Path $script:T.Home 'identity.wrapped.json') | Should -BeFalse
        (Get-Content -LiteralPath (Join-Path $script:T.Home 'identity.txt') -Raw).Trim() |
            Should -BeExactly $script:KeyBefore
        (Invoke-Cli $script:Impl @('get', "$($script:T.Name)/after") -CredHome $script:T.Home -WorkingDirectory $script:T.Proj).StdOut.TrimEnd() |
            Should -BeExactly 'set-while-in-1password'
    }

    It 'changes nothing when 1Password refuses the upload' {
        $r = Invoke-Cli $script:Impl @('key', 'protect', '--1password') -CredHome $script:T.Home `
                        -Environment @{ FAKE_OP_FAIL = 'vault is read-only' }
        $r.ExitCode | Should -Not -Be 0
        $r.StdErr   | Should -Match 'vault is read-only'
        Test-Path -LiteralPath (Join-Path $script:T.Home 'identity.txt') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:T.Home 'identity.wrapped.json') | Should -BeFalse
    }
}

Describe '<_> cred key link' -ForEach @('py', 'ps') -Skip:(-not ($script:HasAge -and $script:HasPython)) {

    BeforeAll {
        $script:Impl = $_
        # One machine puts its key in 1Password...
        $script:A = New-Home -Name "lnka$_" -Impl $_
        $null = Invoke-Cli $_ @('key', 'protect', '--1password') -CredHome $script:A.Home
        $script:Ref = (Get-Pointer $script:A.Home).ref
        $script:FreshHome = Join-Path $script:Sandbox "lnkb$_-home"
    }

    It 'points a fresh machine at a key already in 1Password' {
        $r = Invoke-Cli $script:Impl @('key', 'link', $script:Ref) -CredHome $script:FreshHome
        $r.ExitCode | Should -Be 0 -Because $r.StdErr
        (Get-Pointer $script:FreshHome).ref | Should -BeExactly $script:Ref
        Assert-NoKeyOnDisk $script:FreshHome
        # A fresh home has no project registry yet, so name the folder.
        (Invoke-Cli $script:Impl @('get', "$($script:A.Name)/before", '--path', $script:A.Proj) -CredHome $script:FreshHome).StdOut.TrimEnd() |
            Should -BeExactly 'set-before-1password ünï ☃'
    }

    It 'refuses to replace a key that is already here' {
        $other = New-Home -Name "lnkc$($script:Impl)" -Impl $script:Impl
        $r = Invoke-Cli $script:Impl @('key', 'link', $script:Ref) -CredHome $other.Home
        $r.ExitCode | Should -Be 2
        Test-Path -LiteralPath (Join-Path $other.Home 'identity.txt') | Should -BeTrue
    }

    It 'refuses a reference that does not hold an age key' {
        $db = Get-Content -LiteralPath $script:OpDb -Raw | ConvertFrom-Json
        $vault = @($db.items)[0].vault.id
        $item  = @($db.items)[0].id
        $h = Join-Path $script:Sandbox "lnkd$($script:Impl)-home"
        $r = Invoke-Cli $script:Impl @('key', 'link', "op://$vault/$item/notesPlain") -CredHome $h
        $r.ExitCode | Should -Be 4
        $r.StdErr   | Should -Match 'age key'
        Test-Path -LiteralPath (Join-Path $h 'identity.wrapped.json') | Should -BeFalse
    }

    It 'refuses something that is not a secret reference' {
        $r = Invoke-Cli $script:Impl @('key', 'link', 'Private/item/password') -CredHome (Join-Path $script:Sandbox "lnke$($script:Impl)-home")
        $r.ExitCode | Should -Be 2
        $r.StdErr   | Should -Match 'op://'
    }
}

Describe 'Both doctors report a 1Password key the same way' -Skip:(-not ($script:HasAge -and $script:HasPython)) {

    It 'adds the same 1password row' {
        $t = New-Home -Name 'opdoc' -Impl 'py'
        $null = Invoke-Cli py @('key', 'protect', '--1password') -CredHome $t.Home
        $rows = foreach ($impl in 'py', 'ps') {
            $out = (Invoke-Cli $impl @('doctor', '--path', $t.Proj) -CredHome $t.Home).StdOut
            ($out -split "`r?`n" | Where-Object { $_ -match '^\s*1password\s' }) -join ''
        }
        $rows[0] | Should -Match '1password\s+Ok'
        $rows[1] | Should -Match '1password\s+Ok'
    }
}
