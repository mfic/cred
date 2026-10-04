#requires -Version 5.1

function Protect-CredIdentity {
    <#
        .SYNOPSIS
        Wrap your age key with the operating system's keystore.

        .DESCRIPTION
        By default the key is a file whose only protection is its ACL: anything
        running as you can read it, and so can anyone who walks off with the
        disk. Wrapping it with DPAPI binds it to your Windows account on this
        machine, so the file on disk is useless to anyone else.

        Nothing else changes. The unwrapped key is never written anywhere -- it
        is unwrapped in memory and handed to age over a pipe -- and the store
        itself stays OS-independent, so it still travels with the code and still
        opens on Linux.

        Back the key up somewhere safe BEFORE wrapping it. A DPAPI-wrapped key
        does not survive a reinstall, a new machine, or a changed account.

        .EXAMPLE
        Protect-CredIdentity

        .EXAMPLE
        Protect-CredIdentity -Backup C:\safe\age-key-backup.txt

        .EXAMPLE
        Protect-CredIdentity -OnePassword -Vault Dev
        # Moves the key into a 1Password item and leaves only its op://
        # reference here. Unlike DPAPI this survives a new machine: link to it
        # there with Connect-CredIdentity.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param(
        [string]$Path,
        [string]$Backup,
        [switch]$Force,
        # Which backend's key. Only providers whose key is a file cred manages
        # can be wrapped; any other is refused by name rather than silently
        # having age's key wrapped on its behalf.
        [string]$Provider = 'age',
        # Hold the key in 1Password instead of the OS keystore.
        [switch]$OnePassword,
        # The 1Password vault; default is the account's own.
        [string]$Vault
    )

    $null = Assert-CredKeystoreSupported -ProviderName $Provider

    if ($OnePassword) {
        if (-not $Path) { $Path = Get-CredIdentityPath -Config $null -ProviderName $Provider }
        if (-not $PSCmdlet.ShouldProcess($Path, 'Move into 1Password')) { return }
        $ConfirmPreference = 'None'   # our gate is answered; don't leak -Confirm downstream
        return (Move-CredIdentityToOnePassword -Path $Path -Backup $Backup -Vault $Vault -Force:$Force -Provider $Provider)
    }

    if (-not (Test-CredKeystoreAvailable)) {
        throw (New-CredErrorRecord -Code 'ProviderMissing' `
            -Message "No OS keystore is available on this platform." `
            -Next @("On Windows this uses DPAPI and needs nothing installed.",
                    "Elsewhere, protect the key file itself with a passphrase: age -p identity.txt"))
    }

    if (-not $Path) { $Path = Get-CredIdentityPath -Config $null -ProviderName $Provider }

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw (New-CredErrorRecord -Code 'NoIdentity' -Target $Path `
            -Message "No key at '$Path' to wrap." -Next "Create one first: cred keygen")
    }
    if (Test-CredIdentityIsWrapped -Path $Path) {
        Write-Verbose "'$Path' is already wrapped."
        return [pscustomobject]@{ Path = $Path; Protection = (Get-CredIdentityProtection -Path $Path); Changed = $false }
    }

    $text = Get-CredFileText -Path $Path
    Save-CredIdentityBackup -Text $text -Backup $Backup -Force:$Force -Warn:(-not $Force)

    $target = Join-Path (Split-Path -Parent $Path) $script:CredWrappedIdentityName
    if (-not $PSCmdlet.ShouldProcess($Path, "Wrap with $(Get-CredKeystoreName)")) { return }
    $ConfirmPreference = 'None'   # our gate is answered; don't leak -Confirm downstream

    $null = Write-CredIdentityFile -Path $target -Text $text -Wrap -Confirm:$false

    # Prove the wrapped copy opens before removing the original.
    $check = Get-CredIdentityText -Path $target
    if ($check.Trim() -ne $text.Trim()) {
        Remove-Item -LiteralPath $target -Force -Confirm:$false -ErrorAction SilentlyContinue
        throw (New-CredErrorRecord -Code 'NoIdentity' `
            -Message 'The wrapped key did not read back identically, so nothing was changed.' `
            -Next "Your original key at '$Path' is untouched. Please report this.")
    }

    if ($Path -ne $target) { Remove-Item -LiteralPath $Path -Force -Confirm:$false }

    return [pscustomobject]@{
        Path       = $target
        Protection = (Get-CredKeystoreName)
        Changed    = $true
        Backup     = $Backup
    }
}

function Save-CredIdentityBackup {
    <# Honour -Backup before the local key goes away, or say there is none. #>
    [CmdletBinding()]
    param([string]$Text, [string]$Backup, [switch]$Force, [switch]$Warn)

    if ($Backup) {
        if ((Test-Path -LiteralPath $Backup) -and -not $Force) {
            throw (New-CredErrorRecord -Code 'Usage' -Target $Backup `
                -Message "'$Backup' already exists." -Next "Choose another path, or pass -Force.")
        }
        Write-CredPrivateFileText -Path $Backup -Text $Text
        Write-Warning "Unwrapped key copied to '$Backup'. That file is the key -- store it somewhere safe and offline."
    }
    elseif ($Warn) {
        Write-Warning "No -Backup given. If this account or machine is lost, a wrapped key cannot be recovered."
    }
}

function Move-CredIdentityToOnePassword {
    <#
        The -OnePassword half of Protect-CredIdentity. Peer of
        _key_protect_1password in python/cred.py.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([string]$Path, [string]$Backup, [string]$Vault, [switch]$Force, [string]$Provider)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw (New-CredErrorRecord -Code 'NoIdentity' -Target $Path `
            -Message "No key at '$Path' to move into 1Password." -Next "Create one first: cred keygen")
    }
    if (Test-CredIdentityIsWrapped -Path $Path) {
        return [pscustomobject]@{ Path = $Path; Protection = (Get-CredIdentityProtection -Path $Path); Changed = $false }
    }

    $text = Get-CredFileText -Path $Path
    $keys = @(Get-CredAgeKeyLine $text)
    if ($keys.Count -ne 1) {
        throw (New-CredErrorRecord -Code 'NoIdentity' -Target $Path `
            -Message "'$Path' holds $($keys.Count) age keys; a 1Password item holds one." `
            -Next 'Split the file so each key is its own identity, then try again.')
    }
    # No warning without -Backup: the 1Password item is itself the copy that
    # survives this machine.
    Save-CredIdentityBackup -Text $text -Backup $Backup -Force:$Force

    $hostName  = [System.Net.Dns]::GetHostName()
    $recipient = & (Get-CredProviderInternal -Name $Provider).GetRecipient $null
    $ref = Save-CredOnePasswordKey -Key $keys[0] -Vault $Vault -Title "cred age key ($hostName)" `
                                   -Notes "age identity for cred, created on $hostName.`nPublic key: $recipient"

    # Prove 1Password hands back the same key before deleting the only other
    # copy. If it does not, the item stays and the local key is untouched.
    $back = @(Get-CredAgeKeyLine (Read-CredOnePasswordKey -Reference $ref))
    if ($back.Count -ne 1 -or $back[0] -cne $keys[0]) {
        throw (New-CredErrorRecord -Code 'NoIdentity' `
            -Message '1Password did not hand back the key it was given, so nothing here was changed.' `
            -Next "Your key at '$Path' is untouched. Delete the item at $ref.")
    }

    $target = Join-Path (Split-Path -Parent $Path) $script:CredWrappedIdentityName
    Write-CredOnePasswordPointer -Path $target -Reference $ref
    if ($Path -ne $target) { Remove-Item -LiteralPath $Path -Force -Confirm:$false }

    return [pscustomobject]@{
        Path       = $target
        Protection = $script:CredOnePassword
        Changed    = $true
        Backup     = $Backup
        Reference  = $ref
    }
}

function Connect-CredIdentity {
    <#
        .SYNOPSIS
        Point this machine at an age key that is already in 1Password.

        .DESCRIPTION
        Writes an identity file that holds only the op:// secret reference. The
        key is read from 1Password each time it is needed and never written
        here. Refuses to replace a key that is already on this machine unless
        -Force, which backs it up first.

        Peer of `cred key link` in python/cred.py.

        .EXAMPLE
        Connect-CredIdentity -Reference op://Dev/abc123/password
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Reference,
        [string]$Path,
        [switch]$Force,
        [string]$Provider = 'age'
    )

    $null = Assert-CredKeystoreSupported -ProviderName $Provider
    if (-not (Test-CredSecretReference $Reference)) {
        throw (New-CredErrorRecord -Code 'Usage' -Target $Reference `
            -Message "'$Reference' is not a 1Password secret reference." `
            -Next @('It looks like op://<vault>/<item>/password.',
                    'Copy it from the item in 1Password: right-click the field, Copy Secret Reference.'))
    }
    if (-not $Path) { $Path = Get-CredIdentityPath -Config $null -ProviderName $Provider }
    $exists = Test-Path -LiteralPath $Path -PathType Leaf
    if ($exists -and -not $Force) {
        throw (New-CredErrorRecord -Code 'Usage' -Target $Path `
            -Message "There is already a key at '$Path' ($(Get-CredIdentityProtection -Path $Path))." `
            -Next @('Linking would replace it. Anything encrypted only to it would become unreadable here.',
                    "To replace it anyway (it is backed up first): cred key link $Reference --force"))
    }
    if (-not $PSCmdlet.ShouldProcess($Path, "Link to $Reference")) { return }
    $ConfirmPreference = 'None'   # our gate is answered; don't leak -Confirm downstream

    $null = Read-CredOnePasswordKey -Reference $Reference   # refuses a reference that is not an age key

    $backup = $null
    if ($exists) {
        $stamp  = [DateTime]::UtcNow.ToString('yyyyMMddHHmmss')
        $backup = "$Path.$stamp.bak"
        Move-Item -LiteralPath $Path -Destination $backup -Confirm:$false
        $null = Protect-CredPath -Path $backup
    }

    $parent = Split-Path -Parent $Path
    $null = New-CredDirectory -Path $parent
    $target = Join-Path $parent $script:CredWrappedIdentityName
    Write-CredOnePasswordPointer -Path $target -Reference $Reference

    return [pscustomobject]@{
        Path      = $target
        Reference = $Reference
        Backup    = $backup
        Recipient = (& (Get-CredProviderInternal -Name $Provider).GetRecipient $null)
    }
}

function Unprotect-CredIdentity {
    <#
        .SYNOPSIS
        Unwrap the key back to a plain, permission-restricted file.

        .DESCRIPTION
        Do this before moving to a new machine or account: a DPAPI-wrapped key
        cannot be opened anywhere else.

        .EXAMPLE
        Unprotect-CredIdentity
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param([string]$Path, [string]$Provider = 'age')

    $null = Assert-CredKeystoreSupported -ProviderName $Provider
    if (-not $Path) { $Path = Get-CredIdentityPath -Config $null -ProviderName $Provider }

    if (-not (Test-CredIdentityIsWrapped -Path $Path)) {
        Write-Verbose "'$Path' is not wrapped."
        return [pscustomobject]@{ Path = $Path; Protection = 'none'; Changed = $false }
    }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Unwrap to a plaintext key file')) { return }
    $ConfirmPreference = 'None'   # our gate is answered; don't leak -Confirm downstream

    $ref    = Get-CredIdentityReference -Path $Path
    $text   = Get-CredIdentityText -Path $Path
    $target = Join-Path (Split-Path -Parent $Path) 'identity.txt'

    $null = Write-CredIdentityFile -Path $target -Text $text -Confirm:$false
    Remove-Item -LiteralPath $Path -Force -Confirm:$false

    if ($ref) { Write-Warning "The copy in 1Password ($ref) is still there. Delete it there if you no longer want it." }

    Write-Warning "'$target' is now a plaintext key, protected only by file permissions."
    return [pscustomobject]@{ Path = $target; Protection = 'none'; Changed = $true }
}

function Get-CredIdentityProtection {
    <#
        .SYNOPSIS
        The mechanism a wrapped key names, or 'file-permissions' if it is
        plain.

        .DESCRIPTION
        Read from the file rather than derived from the platform, for the same
        reason identity_text dispatches on what the file says: a key wrapped on
        another machine is precisely the case worth being able to see. Both
        `cred key` and `cred doctor` ask this, and the doctor used to answer it
        by naming DPAPI for any wrapped key at all -- which labelled a
        systemd-creds key as DPAPI on the one report meant to tell you the
        truth about your key.

        Peer of identity_protection in python/cred_store.py.

        .EXAMPLE
        Get-CredIdentityProtection -Path $env:APPDATA\cred\identity.wrapped.json
        # dpapi-currentuser
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)

    return (Read-CredIdentityFile -Path $Path).Protection
}

function Get-CredIdentityInfo {
    <#
        .SYNOPSIS
        Where your key is, how it is protected, and what its public half is.

        .EXAMPLE
        Get-CredIdentityInfo
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([string]$Path, [string]$Provider = 'age')

    if (-not $Path) { $Path = Get-CredIdentityPath -Config $null -ProviderName $Provider }
    $exists = Test-Path -LiteralPath $Path -PathType Leaf

    [pscustomobject]@{
        Path             = $Path
        Exists           = $exists
        Protection       = if ($exists) { Get-CredIdentityProtection -Path $Path } else { 'file-permissions' }
        Reference        = if ($exists) { Get-CredIdentityReference -Path $Path } else { $null }
        Private          = if ($exists) { Test-CredPathIsPrivate -Path $Path } else { $false }
        KeystoreAvailable = (Test-CredKeystoreAvailable)
        Recipient        = if ($exists) { try { & (Get-CredProviderInternal -Name $Provider).GetRecipient $null } catch { $null } } else { $null }
    }
}
