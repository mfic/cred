#requires -Version 5.1
<#
    OnePassword.ps1 -- the age key in a 1Password item instead of on disk.

    Not a keystore in Platform.ps1's sense: it is an install rather than part
    of the OS, and with the desktop app it asks (Windows Hello) the first time
    in a while. That trade is deliberate. Unattended use goes through a service
    account, which `op` picks up from OP_SERVICE_ACCOUNT_TOKEN and which never
    prompts.

    The identity file keeps its format and its name. Instead of `data` it holds
    `ref`, an op:// secret reference -- not a secret, so it may go on argv. The
    key itself only ever crosses a pipe: out of `op read` on stdout, into
    `op item create` on stdin as an item template.

    Peer of the 1Password section of python/cred_store.py.
#>

$script:CredOnePassword = '1password'

function Resolve-CredOnePasswordCli {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $op = Resolve-CredExecutable -Name 'op' -OverridePath $env:CRED_OP_PATH
    if (-not $op) {
        throw (New-CredErrorRecord -Code 'ProviderMissing' `
            -Message "The 1Password CLI ('op') was not found, and your key is in 1Password." `
            -Next @("Install it:  winget install AgileBits.1Password.CLI   (or: brew install 1password-cli)",
                    'Then re-run: cred doctor'))
    }
    return $op
}

function New-CredOnePasswordError {
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param([string]$What, [string]$StdErr)

    $why = if ($StdErr) { $StdErr.Trim() } else { 'op exited without saying why' }
    return (New-CredErrorRecord -Code 'NoIdentity' -Message "1Password did not ${What}: $why" `
        -Next @('Unlock the 1Password app, and turn on Settings > Developer > Integrate with 1Password CLI.',
                'For scripts and CI, set OP_SERVICE_ACCOUNT_TOKEN to a service account that can use this vault. It never prompts.',
                'If op says the item or vault does not exist, the reference is wrong: cred key link <op://vault/item/password> --force',
                # Not `op whoami`: with the desktop app it says "not signed in"
                # even while every other command works.
                'Check it by hand with: op vault list'))
}

function Test-CredSecretReference {
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Reference)

    return ($Reference -and $Reference.StartsWith('op://') -and
            ($Reference.Substring(5) -split '/').Count -ge 3)
}

function Get-CredAgeKeyLine {
    <# The secret-key lines of an age identity, without its comments. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([string]$Text)

    return @(($Text -split "`r?`n") | ForEach-Object { $_.Trim() } |
             Where-Object { $_.StartsWith('AGE-SECRET-KEY-') })
}

function Read-CredOnePasswordKey {
    <#
        .SYNOPSIS
        The age key from a secret reference. In memory only.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$Reference)

    if (-not (Test-CredSecretReference $Reference)) {
        throw (New-CredErrorRecord -Code 'NoIdentity' `
            -Message "Your key file points at 1Password, but '$Reference' is not a secret reference." `
            -Next 'Point it at the key again: cred key link op://<vault>/<item>/password')
    }
    $r = Invoke-CredProcess -FilePath (Resolve-CredOnePasswordCli) -ArgumentList @('read', '--no-newline', $Reference)
    if ($r.ExitCode -ne 0) { throw (New-CredOnePasswordError -What "hand over your key ($Reference)" -StdErr $r.StdErr) }

    $text = [System.Text.Encoding]::UTF8.GetString($r.StdOut)
    if (@(Get-CredAgeKeyLine $text).Count -eq 0) {
        throw (New-CredErrorRecord -Code 'NoIdentity' -Message "'$Reference' does not hold an age key." `
            -Next "It should start with AGE-SECRET-KEY-. Check the vault, item and field, and that the field is the item's password.")
    }
    return "$text`n"
}

function Save-CredOnePasswordKey {
    <#
        .SYNOPSIS
        Create a Password item holding the key, and return its secret reference.

        .DESCRIPTION
        The template goes on stdin: `op` documents assignment arguments as
        visible to other processes, and a template as the way to pass a secret.
        The reference uses IDs rather than names, so renaming the item or its
        vault does not break it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Key,
        [string]$Vault,
        [Parameter(Mandatory)][string]$Title,
        [string]$Notes
    )

    $template = ConvertTo-CredJson ([ordered]@{
        title    = $Title
        category = 'PASSWORD'
        fields   = @(
            [ordered]@{ id = 'password'; type = 'CONCEALED'; purpose = 'PASSWORD'; label = 'password'; value = $Key }
            [ordered]@{ id = 'notesPlain'; type = 'STRING'; purpose = 'NOTES'; label = 'notesPlain'; value = $Notes }
        )
    })
    $argv = @('item', 'create', '--format', 'json')
    if ($Vault) { $argv += @('--vault', $Vault) }

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($template)
    try {
        $r = Invoke-CredProcess -FilePath (Resolve-CredOnePasswordCli) -ArgumentList ($argv + '-') -InputBytes $bytes
    }
    finally { [array]::Clear($bytes, 0, $bytes.Length) }
    if ($r.ExitCode -ne 0) { throw (New-CredOnePasswordError -What 'store your key' -StdErr $r.StdErr) }

    $item = ConvertFrom-CredJson ([System.Text.Encoding]::UTF8.GetString($r.StdOut))
    return "op://$($item.vault.id)/$($item.id)/password"
}

function Write-CredOnePasswordPointer {
    <# The identity file for a key held in 1Password. Same shape both sides. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Reference)

    $json = ConvertTo-CredJson ([ordered]@{
        format     = $script:CredIdentityFormat
        version    = 1
        protection = $script:CredOnePassword
        note       = 'The key is in 1Password. This file only says where.'
        ref        = $Reference
    })
    Write-CredPrivateFileText -Path $Path -Text $json
}

function Get-CredIdentityReference {
    <# The op:// reference a 1Password identity file holds, else $null. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)

    $file = Read-CredIdentityFile -Path $Path
    if ($file.Protection -ne $script:CredOnePassword) { return $null }
    return [string]$file.Meta.ref
}
