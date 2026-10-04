"""
cred_store.py -- the store, as a Python library.

This is a peer implementation, not a wrapper. It reads and writes exactly the
same files as the PowerShell module because the formats are the contract:

    .creds/config.json   plain JSON, committed
    .creds/store.age     an age file whose plaintext is
                         {"version":1,"values":{"<key>":{"user":..,"secret":..}}}

Same invariants as the PowerShell side, for the same reasons:
  - plaintext never reaches disk; age is driven over pipes
  - secrets are never command-line arguments
  - writes take an exclusive lock, stage, verify by decrypting, then replace

Requires: Python 3.8+ and the `age` binary. Nothing from PyPI.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CONFIG_VERSION = 1
STORE_VERSION = 1
CREDS_DIR = ".creds"
CONFIG_NAME = "config.json"
LOCK_NAME = ".lock"
WRAPPED_IDENTITY_NAME = "identity.wrapped.json"
IDENTITY_FORMAT = "cred-identity"

EXIT_OK = 0
EXIT_GENERAL = 1
EXIT_USAGE = 2
EXIT_NOT_FOUND = 3
EXIT_KEY = 4
EXIT_BACKEND = 5
EXIT_CORRUPT = 6
EXIT_LOCKED = 7
EXIT_COMMAND = 8


class CredError(Exception):
    """A failure that knows what the user should do about it.

    Never carries a secret value. It may name a project or a key -- both are
    already plaintext in the repo -- but never anything from the store.
    """

    def __init__(self, message: str, next_steps: Optional[List[str]] = None,
                 code: int = EXIT_GENERAL):
        super().__init__(message)
        self.message = message
        self.next_steps = [s for s in (next_steps or []) if s]
        self.code = code

    def render(self) -> str:
        out = [self.message]
        if self.next_steps:
            out.append("")
            out.append("Next:")
            out.extend("  " + s for s in self.next_steps)
        return "\n".join(out)


# --------------------------------------------------------------- platform ---

def is_windows() -> bool:
    return os.name == "nt"


def cred_home() -> Path:
    """Per-user config root. Must agree with the PowerShell module exactly."""
    override = os.environ.get("CRED_HOME")
    if override:
        return Path(override).expanduser().resolve()
    if is_windows():
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "cred"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "cred"


def _sid_to_string(sid_ptr: int) -> Optional[str]:
    """A PSID as its 'S-1-5-...' text, or None if it cannot be converted.

    Every SID this module reports -- the current user's, and each one on a
    DACL -- comes back through here, so there is one answer to what a SID
    looks like as a string.
    """
    import ctypes
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except OSError:
        return None

    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p,
                                                ctypes.POINTER(ctypes.c_wchar_p)]
    advapi32.ConvertSidToStringSidW.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    out = ctypes.c_wchar_p()
    if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid_ptr), ctypes.byref(out)):
        return None
    try:
        return out.value
    finally:
        kernel32.LocalFree(ctypes.cast(out, ctypes.c_void_p))


def current_user_sid() -> Optional[str]:
    """This process's user SID, as a string. Windows only.

    Via ctypes rather than `whoami /user`: Git Bash and other POSIX layers put
    their own whoami ahead of System32 on PATH, and only the Windows one knows
    what a SID is. It is also exactly what the PowerShell peer restricts to --
    WindowsIdentity.GetCurrent().User -- so both editions name the same
    principal rather than one naming a SID and the other a localised,
    possibly ambiguous account name.

    Both writing permissions (`_windows_restrict`) and reading them back
    (`path_is_private`) ask this, and they must name the same principal or
    `cred doctor` reports a finding against permissions cred itself just set.
    """
    import ctypes
    from ctypes import wintypes

    TOKEN_QUERY = 0x0008
    TOKEN_USER_INFO = 1

    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except OSError:
        return None

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                             ctypes.c_void_p, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(),
                                     TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(token, TOKEN_USER_INFO, None, 0,
                                     ctypes.byref(size))
        if not size.value:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, TOKEN_USER_INFO, buf,
                                            size.value, ctypes.byref(size)):
            return None
        # TOKEN_USER opens with a SID_AND_ATTRIBUTES whose first member is the
        # PSID, so the pointer we want is the first machine word of the buffer.
        return _sid_to_string(ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0])
    finally:
        kernel32.CloseHandle(token)


def _icacls(*args: str) -> bool:
    try:
        cp = subprocess.run(["icacls", *args], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, check=False)
    except OSError:
        return False
    return cp.returncode == 0


def _windows_restrict(path: Path) -> bool:
    """Give a path a protected DACL naming only this user's SID.

    Two icacls calls, because no single one does this:

        /reset                     drop every explicit ACE, back to inherited
        /inheritance:r /grant:r    drop the inherited ones, name our SID

    The old single call was `/inheritance:r /grant:r "%USERNAME%:(F)"`, which
    removes only *inherited* ACEs -- and the default DACL Windows puts on a new
    file is entirely explicit, so every other principal survived. icacls
    exited 0 having changed nothing, which is how the identity key kept its
    day-one permissions while `cred doctor` printed a warning and
    `cred doctor --repair` claimed to have fixed it.

    Between the two calls the path carries its parent's inheritable ACEs. For
    the directories cred owns that is narrower than what it replaces, and a
    staged file is not published yet, so this does not widen anything.
    """
    sid = current_user_sid()
    if not sid:
        return False
    # A directory has to hand the same single ACE to whatever is created in it.
    rights = "(OI)(CI)F" if path.is_dir() else "(F)"
    if not _icacls(str(path), "/reset"):
        return False
    return _icacls(str(path), "/inheritance:r", "/grant:r", f"*{sid}:{rights}")


def restrict_path(path: Path) -> bool:
    """Make a file or directory readable only by this user. True if it worked.

    Never raises -- being unable to tighten permissions must not stop someone
    managing their secrets. But it no longer fails silently either: callers
    that can say something about it now can, because a total no-op used to be
    indistinguishable from success.

    Peer of Protect-CredPath in the PowerShell module.
    """
    try:
        if is_windows():
            return _windows_restrict(path)
        os.chmod(path, 0o700 if path.is_dir() else 0o600)
        return True
    except Exception:
        return False


# ------------------------------------------- permissions, read back again ---
# restrict_path sets permissions; these report on them, for `cred doctor`.
# Windows answers are compared as SIDs and not as account names, because the
# names are localised -- BUILTIN\Administrators is VORDEFINIERT\Administratoren
# on a German Windows -- and a check that read names would report a finding
# that is not there. Peer of Test-CredPathIsPrivate in Private/Platform.ps1.

_SID_LOCAL_SYSTEM = "S-1-5-18"
_SID_ADMINISTRATORS = "S-1-5-32-544"


def _dacl_allow_sids(path: Path) -> Optional[List[str]]:
    """Every SID with an allow entry on `path`, or None if it cannot be read."""
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class ACL_HEAD(ctypes.Structure):
        _fields_ = [("AclRevision", ctypes.c_ubyte), ("Sbz1", ctypes.c_ubyte),
                    ("AclSize", ctypes.c_ushort), ("AceCount", ctypes.c_ushort),
                    ("Sbz2", ctypes.c_ushort)]

    class ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte),
                    ("AceSize", ctypes.c_ushort)]

    advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetNamedSecurityInfoW.restype = ctypes.c_uint
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    SE_FILE_OBJECT, DACL_SECURITY_INFORMATION = 1, 0x00000004
    ACCESS_ALLOWED_ACE_TYPE = 0

    pdacl, psd = ctypes.c_void_p(), ctypes.c_void_p()
    if advapi32.GetNamedSecurityInfoW(str(path), SE_FILE_OBJECT,
                                      DACL_SECURITY_INFORMATION, None, None,
                                      ctypes.byref(pdacl), None,
                                      ctypes.byref(psd)) != 0:
        return None
    try:
        if not pdacl:
            return None                      # a NULL DACL grants everyone access
        acl = ctypes.cast(pdacl, ctypes.POINTER(ACL_HEAD)).contents
        sids: List[str] = []
        for i in range(acl.AceCount):
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(pdacl, i, ctypes.byref(ace)):
                continue
            header = ctypes.cast(ace, ctypes.POINTER(ACE_HEADER)).contents
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE:
                continue
            # ACCESS_ALLOWED_ACE is a 4-byte header, a 4-byte mask, then the SID.
            text = _sid_to_string(ace.value + 8)
            if text:
                sids.append(text)
        return sids
    finally:
        if psd:
            kernel32.LocalFree(psd)


def path_is_private(path: Path) -> bool:
    """True when only this user can read `path`. Best effort, never a gate.

    Reported by `cred doctor` and nothing else: a permission check that fails
    closed would otherwise stop someone managing their own secrets on a
    filesystem that cannot answer the question.
    """
    if not path.exists():
        return False
    if not is_windows():
        try:
            return (path.stat().st_mode & 0o077) == 0
        except OSError:
            return False
    try:
        sids = _dacl_allow_sids(path)
        me = current_user_sid()
    except Exception:
        return False
    if sids is None or me is None:
        return False
    # LocalSystem and Administrators can read anything anyway, so their
    # presence is not a finding.
    benign = {me, _SID_LOCAL_SYSTEM, _SID_ADMINISTRATORS}
    return all(s in benign for s in sids)


def drop_foreign_access(path: Path) -> None:
    """Remove explicit grants held by anyone but this user.

    restrict_path's `icacls /inheritance:r /grant:r` replaces *this* user's
    entry and drops inherited ones, but an explicit grant made to somebody else
    survives it untouched -- which is the one thing `cred doctor --repair`
    exists to undo. Benign holders are left alone: LocalSystem and
    Administrators can read anything on the machine anyway, so removing them
    buys nothing and is a change this command has no reason to make.
    """
    if not is_windows():
        return
    me = current_user_sid()
    if not me:
        return
    foreign = [s for s in (_dacl_allow_sids(path) or [])
               if s not in (me, _SID_LOCAL_SYSTEM, _SID_ADMINISTRATORS)]
    if not foreign:
        return
    args = [str(path)]
    for sid in foreign:
        args += ["/remove:g", f"*{sid}"]
    _icacls(*args)


def repair_permissions() -> Tuple[Path, List[Path]]:
    """Re-apply restrictive permissions to the cred home and its files.

    Peer of Repair-CredHealth. Only the directory cred owns; a key placed
    elsewhere with CRED_IDENTITY_FILE is the caller's to look after. Returns
    the paths restrict_path could not fix -- it never raises, so a silent
    failure used to be indistinguishable from success.
    """
    home = cred_home()
    home.mkdir(parents=True, exist_ok=True)
    failed = []
    if not restrict_path(home):
        failed.append(home)
    drop_foreign_access(home)
    for child in home.iterdir():
        if child.is_file():
            if not restrict_path(child):
                failed.append(child)
            drop_foreign_access(child)
    return home, failed


def git_ignores(root: Path, relative: str) -> Optional[bool]:
    """Whether git ignores `relative` inside `root`. None if git cannot say."""
    if not (root / ".git").exists():
        return None
    git = find_executable("git")
    if not git:
        return None
    try:
        rc, _, _ = _run([git, "-C", str(root), "check-ignore", "-q", relative],
                        timeout=15)
    except CredError:
        return None
    return rc == 0                          # 1 means "not ignored", 128 an error


def find_executable(name: str, override_env: Optional[str] = None) -> Optional[str]:
    if override_env:
        p = os.environ.get(override_env)
        if p and Path(p).is_file():
            return p
    from shutil import which
    found = which(name)
    if found:
        return found
    if is_windows():
        local = os.environ.get("LOCALAPPDATA")
        if local:
            shim = Path(local) / "Microsoft" / "WinGet" / "Links" / f"{name}.exe"
            if shim.is_file():
                return str(shim)
    return None


def require_age() -> str:
    age = find_executable("age", "CRED_AGE_PATH")
    if not age:
        raise CredError(
            "The 'age' encryption backend was not found.",
            ["Install age:  winget install FiloSottile.age   "
             "(or: brew install age / apt install age)",
             "Then re-run: cred doctor"],
            EXIT_BACKEND)
    return age


# ------------------------------------------------------------------- json ---

def read_text(path: Path) -> str:
    # utf-8-sig so a file written by a BOM-happy Windows tool still parses.
    return path.read_text(encoding="utf-8-sig")


def unreadable_next_steps(path: Path) -> List[str]:
    """What to tell someone whose own config file will not open for them.

    Nearly always an ownership accident rather than damage: a file written by
    an elevated shell gets the admin token's descriptor -- owner
    BUILTIN\\Administrators, no ACE for the human -- and from then on the
    unelevated user cannot read it, or even read its ACL.
    """
    if is_windows():
        me = os.environ.get("USERNAME") or "<you>"
        return [f'See who owns it: icacls "{path}"',
                f'Take it back:    takeown /f "{path}" && '
                f'icacls "{path}" /inheritance:r /grant:r "{me}:(F)"',
                "A file written by an elevated shell belongs to Administrators, "
                "not to you."]
    return [f"See the mode:  ls -l '{path}'",
            f"Take it back:  chown \"$USER\" '{path}' && chmod 600 '{path}'"]


def read_text_checked(path: Path, what: str) -> str:
    """read_text(), but an I/O failure reports itself as one.

    Every caller parses JSON out of the result. Leaving the read inside the
    caller's try meant an access-denied arrived as "not valid JSON", whose
    advice is to delete the file -- so the cure for a permission bit was to
    destroy a perfectly good registry. FileNotFoundError is rethrown untouched;
    callers have their own words for that.

    Peer of Read-CredTextFile in the PowerShell module.
    """
    try:
        return read_text(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise CredError(f"Cannot read the {what} at '{path}': {detail}.",
                        unreadable_next_steps(path), EXIT_GENERAL) from exc


def write_bytes_atomic(path: Path, data: bytes) -> None:
    tmp = stage_bytes(path, data)
    commit_staged(tmp, path)


def stage_bytes(path: Path, data: bytes) -> Path:
    """Write to a temp file beside `path` and return it, uncommitted."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".tmp")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    return tmp


def commit_staged(tmp: Path, dest: Path) -> None:
    """Atomic replace. os.replace is atomic on both POSIX and Windows."""
    os.replace(str(tmp), str(dest))


def write_text_atomic(path: Path, text: str) -> None:
    """Not for secrets: the staged file is world-readable until it is committed.

    Anything that is itself a secret goes through write_private_text.
    """
    write_bytes_atomic(path, text.encode("utf-8"))


def dump_json(obj: Any) -> str:
    # ensure_ascii=False keeps the file readable; the PowerShell side reads
    # UTF-8 either way. indent=2 to match what ConvertTo-Json produces.
    return json.dumps(obj, indent=2, ensure_ascii=False)


# --------------------------------------------------------------- identity ---

def identity_path(config: Optional[Dict[str, Any]] = None) -> Path:
    override = os.environ.get("CRED_IDENTITY_FILE")
    if override:
        return Path(override)
    if config and config.get("identityFile"):
        p = Path(str(config["identityFile"]))
        return p if p.is_absolute() else cred_home() / p
    wrapped = cred_home() / WRAPPED_IDENTITY_NAME
    if wrapped.is_file():
        return wrapped
    return cred_home() / "identity.txt"


def identity_protection(path: Path) -> str:
    """The mechanism a wrapped key names, or 'file-permissions' if it is plain.

    Read from the file rather than derived from the platform: a key wrapped on
    another machine is precisely the case worth being able to see.
    """
    if not identity_is_wrapped(path):
        return "file-permissions"
    try:
        return str(json.loads(read_text(path)).get("protection") or "unknown")
    except Exception:
        return "unknown"


def identity_is_wrapped(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        head = read_text(path).lstrip()
        if not head.startswith("{"):
            return False
        return json.loads(head).get("format") == IDENTITY_FORMAT
    except Exception:
        return False


def _dpapi_unprotect(blob: bytes) -> bytes:
    """Unwrap a DPAPI CurrentUser blob via ctypes.

    Lets a Python `cred` open a key that `cred key protect` wrapped, so the two
    implementations stay interchangeable on Windows.
    """
    if not is_windows():
        raise CredError(
            "This key is wrapped with Windows DPAPI and cannot be opened here.",
            ["Unwrap it on the Windows account that wrapped it: cred key unprotect",
             "Then copy the resulting identity.txt to this machine."],
            EXIT_KEY)

    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    buf = ctypes.create_string_buffer(blob, len(blob))
    src = DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out))
    if not ok:
        raise CredError(
            "Windows refused to unwrap your key.",
            ["A DPAPI-wrapped key only opens for the account that wrapped it, "
             "on that machine.",
             "If you have moved machine or account, restore your backup and re-wrap:",
             "  cred keygen --protect"],
            EXIT_KEY)
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def identity_text(path: Path) -> str:
    """The age key as text. Exists only in memory; never written anywhere."""
    if not path.is_file():
        raise CredError(
            f"No age identity at '{path}', so the store cannot be opened.",
            ["If this is a new machine, restore your key file to that path.",
             "If this is a new setup, run: cred keygen",
             "To use a key from elsewhere: CRED_IDENTITY_FILE=<path>"],
            EXIT_KEY)

    if not identity_is_wrapped(path):
        return read_text(path)

    meta = json.loads(read_text(path))
    if meta.get("protection") == ONEPASSWORD:
        return onepassword_read(str(meta.get("ref") or ""))
    return keystore_unprotect(base64.b64decode(meta["data"]),
                              str(meta.get("protection") or "")).decode("utf-8")


# ------------------------------------------------------------------- crypto ---

def _run(argv: List[str], stdin_bytes: Optional[bytes] = None,
         timeout: int = 120) -> Tuple[int, bytes, str]:
    """Run a binary with bytes on stdin and bytes on stdout.

    The single choke point through which plaintext leaves or enters this
    module -- mirroring Invoke-CredProcess on the PowerShell side.
    """
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = proc.communicate(input=stdin_bytes or b"", timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise CredError(f"'{argv[0]}' did not finish within {timeout} seconds.",
                        ["Run 'cred doctor' to check the encryption backend."])
    # age appends a "report unexpected errors at ..." line to every failure;
    # it is noise inside a message that already ends with concrete next steps.
    text = " ".join(
        line for line in err.decode("utf-8", "replace").splitlines()
        if "report unexpected or unhelpful errors" not in line).strip()
    return proc.returncode, out, text


def age_encrypt(plain: bytes, recipients: List[str],
                config: Optional[Dict[str, Any]] = None) -> bytes:
    """Encrypt to `recipients`. Takes the seam's signature directly.

    There used to be a one-line _age_encrypt_adapter here purely because this
    function's shape did not match the contract's, which is the tell: the
    mismatch belonged at the seam, not beside it.
    """
    if not recipients:
        raise CredError(
            "This project has no recipients, so nothing could decrypt the store.",
            ["Add your key with: cred recipients add $(cred keygen --show)"])
    age = require_age()
    argv = [age, "--encrypt", "--armor"]
    for r in recipients:
        argv += ["-r", str(r)]          # public keys, safe on a command line
    rc, out, err = _run(argv, plain)
    if rc != 0:
        raise CredError(
            f"age could not encrypt the store: {err}",
            ["Check every recipient in .creds/config.json is a valid age public key.",
             "List them with: cred recipients"])
    return out


def age_decrypt(cipher: bytes, cipher_path: Optional[Path],
                config: Optional[Dict[str, Any]] = None) -> bytes:
    """Decrypt, choosing how to hand age the key.

    A plaintext key goes by path with the ciphertext on stdin. A wrapped key is
    unwrapped in memory and piped to stdin instead, which forces the ciphertext
    to be a file argument -- fine, since ciphertext on disk is what the store
    already is. Either way the unwrapped key never becomes a file.
    """
    age = require_age()
    ident = identity_path(config)

    if not identity_is_wrapped(ident):
        if not ident.is_file():
            raise CredError(
                f"No age identity at '{ident}', so the store cannot be opened.",
                ["If this is a new machine, restore your key file to that path.",
                 "If this is a new setup, run: cred keygen",
                 "To use a key from elsewhere: CRED_IDENTITY_FILE=<path>"],
                EXIT_KEY)
        rc, out, err = _run([age, "--decrypt", "-i", str(ident)], cipher)
    else:
        text = identity_text(ident)
        staged: Optional[Path] = None
        try:
            path = cipher_path
            if path is None or not Path(path).is_file():
                fd, name = tempfile.mkstemp(suffix=".age")
                with os.fdopen(fd, "wb") as fh:
                    fh.write(cipher)          # ciphertext only
                staged = Path(name)
                path = staged
            rc, out, err = _run([age, "--decrypt", "-i", "-", str(path)],
                                text.encode("utf-8"))
        finally:
            if staged:
                staged.unlink(missing_ok=True)

    if rc != 0:
        # age distinguishes "could not open your key" from "could not open the
        # store", and so must we: telling someone whose key needs a passphrase
        # to git checkout their store is both wrong and alarming.
        if "identity file" in err or "passphrase" in err or "/dev/tty" in err:
            raise CredError(
                f"age could not open your key at '{ident}': {err}",
                ["A passphrase-protected key can only be opened from a terminal.",
                 "cred cannot supply it, and age will not read it from a pipe.",
                 "For unattended use, wrap the key with the OS keystore instead:",
                 "  cred key protect"],
                EXIT_KEY)
        if "no identity matched" in err or "no identities" in err:
            steps = ["Your key is not a recipient of this store.",
                     "Ask someone who can already read it to run: "
                     "cred recipients add <your-public-key>",
                     "Print your public key with: cred keygen --show"]
        else:
            steps = ["The store may be damaged. Restore it from git:",
                     "  git checkout HEAD -- .creds/"]
        raise CredError(f"age could not decrypt the store: {err}", steps, EXIT_KEY)
    return out


def age_recipient(config: Optional[Dict[str, Any]] = None) -> str:
    keygen = find_executable("age-keygen", "CRED_AGE_KEYGEN_PATH")
    if not keygen:
        raise CredError("'age-keygen' was not found.",
                        ["Install age: winget install FiloSottile.age"], EXIT_BACKEND)
    ident = identity_path(config)
    if identity_is_wrapped(ident):
        # age-keygen -y reads the identity from stdin when given no INPUT.
        rc, out, err = _run([keygen, "-y"], identity_text(ident).encode("utf-8"))
    else:
        if not ident.is_file():
            raise CredError(f"No age identity found at '{ident}'.",
                            ["Create one with: cred keygen"], EXIT_KEY)
        rc, out, err = _run([keygen, "-y", str(ident)])
    if rc != 0:
        raise CredError(f"Could not read the age identity at '{ident}': {err}",
                        ["Check the file starts with 'AGE-SECRET-KEY-'.",
                         "Regenerate with: cred keygen --force"], EXIT_KEY)
    return out.decode("utf-8").strip().splitlines()[0]


def age_new_identity(path: Path) -> Tuple[Path, str]:
    keygen = find_executable("age-keygen", "CRED_AGE_KEYGEN_PATH")
    if not keygen:
        raise CredError("'age-keygen' was not found.",
                        ["Install age: winget install FiloSottile.age"], EXIT_BACKEND)
    rc, out, err = _run([keygen])
    if rc != 0:
        raise CredError(f"age-keygen failed: {err}", ["Run 'cred doctor'."])
    text = out.decode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    restrict_path(path.parent)
    write_private_text(path, text)
    pub = next((l.strip() for l in text.splitlines() if l.startswith("age1")), "")
    if not pub:
        for line in text.splitlines():
            if "public key:" in line:
                pub = line.split("public key:")[1].strip()
                break
    return path, pub


# --------------------------------------------------------------- providers ---
# The same seam as src/Cred/Private/Providers.ps1, in the same shape. Nothing
# above this layer knows what encryption is, so adding a backend is one entry.
#
#   test         () -> (available: bool, detail: str)
#   new_identity (path) -> (path, recipient)
#   recipient    (config) -> str
#   encrypt      (plain: bytes, recipients: list, config) -> bytes
#   decrypt      (cipher: bytes, cipher_path, config) -> bytes
#
# A provider must not write plaintext to disk and must not put secret material
# on a command line.

def _age_test():
    if not find_executable("age", "CRED_AGE_PATH"):
        return False, "'age' was not found on PATH."
    if not find_executable("age-keygen", "CRED_AGE_KEYGEN_PATH"):
        return False, "'age' found but 'age-keygen' was not."
    return True, "age and age-keygen found."


PROVIDERS: Dict[str, Dict[str, Any]] = {
    "age": {
        "name": "age",
        "summary": "age (X25519, authenticated ChaCha20-Poly1305)",
        "store_file": "store.age",
        "install_hint": "Install age:  winget install FiloSottile.age   "
                        "(or: brew install age / apt install age)",
        "test": _age_test,
        "new_identity": age_new_identity,
        "recipient": age_recipient,
        # cred owns this key file, so it is cred's to locate and to wrap.
        "identity_path": identity_path,
        "supports_keystore": True,
        "encrypt": age_encrypt,
        "decrypt": age_decrypt,
    },
}


def provider_for(config: Optional[Dict[str, Any]] = None,
                 name: Optional[str] = None) -> Dict[str, Any]:
    """The provider a project uses, defaulting to age outside a project."""
    return get_provider(name or (config or {}).get("provider") or "age")


def provider_identity_path(config: Optional[Dict[str, Any]] = None,
                           name: Optional[str] = None) -> Path:
    """Where this project's key lives, according to its provider.

    The peer of Get-CredIdentityPath. Commands used to call identity_path()
    directly, which is age's answer regardless of what the project actually
    uses.
    """
    prov = provider_for(config, name)
    path = prov["identity_path"](config)
    if path is None:
        raise CredError(
            f"The '{prov['name']}' provider does not keep its key in a file "
            "cred manages.",
            ["Its keys live somewhere cred does not own; manage them where "
             "they live.",
             "Only providers with a cred-managed key file support 'cred key'."],
            EXIT_KEY)
    return path


def assert_keystore_supported(config: Optional[Dict[str, Any]] = None,
                              name: Optional[str] = None) -> Dict[str, Any]:
    """Refuse a keystore operation the provider cannot honour."""
    prov = provider_for(config, name)
    if not prov.get("supports_keystore"):
        raise CredError(
            f"The '{prov['name']}' provider has no key for cred to wrap.",
            ["It holds your private key somewhere with its own protection.",
             "'cred key protect' applies to providers whose key is a file "
             "cred manages, such as age."],
            EXIT_USAGE)
    return prov


def get_provider(name: str) -> Dict[str, Any]:
    prov = PROVIDERS.get(name)
    if prov is None:
        known = ", ".join(sorted(PROVIDERS))
        raise CredError(f"Unknown encryption provider '{name}'.",
                        [f"Known providers: {known}",
                         "Fix the 'provider' field in .creds/config.json."],
                        EXIT_BACKEND)
    return prov


# --------------------------------------------------------------- keystore ---
# One wrapped-identity format, more than one mechanism that can wrap it. The
# `protection` field in identity.wrapped.json names the mechanism, so a key
# says what can open it instead of the reader inferring it from the platform.
# `data` is always base64 of the opaque blob that mechanism returned, whatever
# shape the mechanism hands it back in.
#
# What counts as a keystore here: it takes arbitrary bytes, it binds the result
# to this account on this machine, and it never prompts. The last one is the
# point. A keystore that asks a question cannot be used from a script, and a
# script is where credentials are actually needed.

KEYSTORE_DPAPI = "dpapi-currentuser"
KEYSTORE_SYSTEMD = "systemd-creds-user"


def dpapi_protect(data: bytes) -> bytes:
    """Wrap bytes with DPAPI, bound to the current Windows account."""
    if not is_windows():
        raise CredError(
            "DPAPI is a Windows facility and is not available here.",
            ["This machine's keystore, if it has one, is: " + keystore_name()],
            EXIT_BACKEND)

    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    buf = ctypes.create_string_buffer(data, len(data))
    src = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = DATA_BLOB()

    ok = crypt32.CryptProtectData(ctypes.byref(src), None, None, None, None,
                                  0, ctypes.byref(out))
    if not ok:
        raise CredError("Windows refused to wrap the key.",
                        ["Run 'cred doctor' and try again."], EXIT_KEY)
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


# ------------------------------------------------------- systemd-creds -----
# The Linux answer, and the only mechanism off Windows that meets the bar
# above. `systemd-creds` encrypts a named blob with a key held in
# /var/lib/systemd/credential.secret and/or the TPM; since systemd 256 it can
# additionally bind that key to one user. It is not a permission check: the
# uid, the username and the machine-id are folded into the encryption key, and
# the uid comes from SO_PEERCRED on the socket rather than from anything the
# caller says. A blob belonging to another account is not refused, it is
# undecryptable.
#
# We speak Varlink to it directly rather than shelling out. Varlink is
# NUL-terminated JSON over an AF_UNIX socket, which is a dozen lines of stdlib
# and keeps the blob off a command line -- the same rule age is held to here.

SYSTEMD_CREDENTIALS_SOCKET = "/run/systemd/io.systemd.Credentials"

# Authenticated by systemd, and checked on the way back out: it exists so that
# a credential cannot be quietly re-purposed as a different one.
SYSTEMD_CREDENTIAL_NAME = "cred-identity"

# The service reports failures as dotted identifiers rather than prose, so the
# cases we can say something useful about are matched exactly, not by substring.
_SYSTEMD_ERRORS = {
    "io.systemd.Credentials.NameMismatch":
        "This blob was not written by cred, or was written under another name.",
    "io.systemd.Credentials.BadScope":
        "This blob is bound to a different user, or to the system rather than "
        "to an account.",
    "io.systemd.Credentials.BadFormat":
        "This blob is not a systemd credential, or it is damaged.",
    # systemd cannot tell these two apart, and neither can we: a damaged blob
    # and a foreign TPM both surface as one failed integrity check.
    "io.systemd.Credentials.KeyBelongsToOtherTPM":
        "The integrity check failed: either this key was sealed by another "
        "machine's TPM, or the blob is damaged.",
    "io.systemd.Credentials.TPMInDictionaryLockout":
        "The TPM is in lockout and will not answer.",
    "io.systemd.InteractiveAuthenticationRequired":
        "The system refused to act without an interactive prompt.",
}

_systemd_probe: Optional[bool] = None


def _varlink_call(method: str, params: Dict[str, Any],
                  timeout: float = 15.0) -> Dict[str, Any]:
    """One Varlink round trip: NUL-terminated JSON in, NUL-terminated JSON out."""
    import socket

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        try:
            sock.connect(SYSTEMD_CREDENTIALS_SOCKET)
        except OSError as exc:
            raise CredError(
                f"Could not reach systemd's credential service: {exc}",
                ["This needs systemd 256 or newer, running as PID 1.",
                 "Check it is there: systemd-creds --version"],
                EXIT_BACKEND) from exc

        request = json.dumps({"method": method, "parameters": params})
        sock.sendall(request.encode("utf-8") + b"\0")

        chunks: List[bytes] = []
        while not (chunks and chunks[-1].endswith(b"\0")):
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.close()

    raw = b"".join(chunks).rstrip(b"\0")
    if not raw:
        raise CredError("systemd's credential service closed the connection "
                        "without answering.",
                        ["Check the service: systemctl status systemd-creds.socket"],
                        EXIT_BACKEND)
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise CredError("systemd's credential service sent a reply that is "
                        "not valid JSON.", [], EXIT_BACKEND) from exc


def _systemd_creds_call(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    reply = _varlink_call("io.systemd.Credentials." + method, params)
    error = reply.get("error")
    if error:
        detail = _SYSTEMD_ERRORS.get(str(error), f"systemd reported {error}.")
        raise CredError(
            f"systemd-creds could not {method.lower()} the key. {detail}",
            ["A wrapped key only opens for the account and the machine that "
             "wrapped it.",
             "If you have moved either, restore your backup and re-wrap:",
             "  cred keygen --protect"],
            EXIT_KEY)
    return reply.get("parameters") or {}


def systemd_creds_protect(data: bytes) -> bytes:
    """Wrap bytes for this uid on this machine. Returns the raw blob.

    `withKey` is deliberately left unset, so systemd picks the same default its
    own CLI does: host key and TPM where there is one, host key alone where
    there is not. It does not bind to PCRs, so a kernel update does not cost
    you the key.
    """
    params = {"name": SYSTEMD_CREDENTIAL_NAME,
              "scope": "user",
              "data": base64.b64encode(data).decode("ascii")}
    blob = _systemd_creds_call("Encrypt", params)["blob"]
    return base64.b64decode(blob)


def systemd_creds_unprotect(blob: bytes) -> bytes:
    params = {"name": SYSTEMD_CREDENTIAL_NAME,
              "scope": "user",
              "blob": base64.b64encode(blob).decode("ascii")}
    data = _systemd_creds_call("Decrypt", params)["data"]
    return base64.b64decode(data)


def systemd_creds_available() -> bool:
    """Can this machine wrap a key with systemd-creds, for this user?

    Answered by doing it: encrypt a probe and open it again. Nothing else is
    honest, because the answer turns on the systemd version, on the socket
    being reachable, and on /var/lib/systemd being writable and persistent --
    and version-sniffing /etc/os-release gets Ubuntu 24.04 and Debian 12 wrong,
    which are two of the most widely deployed bases there are.
    """
    global _systemd_probe
    if _systemd_probe is not None:
        return _systemd_probe
    _systemd_probe = False
    if is_windows():
        return False
    try:
        import stat
        mode = os.stat(SYSTEMD_CREDENTIALS_SOCKET).st_mode
        if not stat.S_ISSOCK(mode):
            return False
        probe = b"cred keystore probe"
        _systemd_probe = systemd_creds_unprotect(systemd_creds_protect(probe)) == probe
    except Exception:
        _systemd_probe = False
    return _systemd_probe


def systemd_version() -> Optional[int]:
    """The running systemd's major version, for a message that has to explain
    why the keystore is missing. None if systemd is not here at all."""
    if is_windows():
        return None
    try:
        rc, out, _ = _run(["systemctl", "--version"], timeout=10)
    except Exception:
        return None
    if rc != 0:
        return None
    # "systemd 261 (261.2-1-arch)"
    for word in out.decode("utf-8", "replace").split():
        if word.isdigit():
            return int(word)
    return None


# ------------------------------------------------------- keystore, chosen ---

def keystore_name() -> str:
    """The mechanism this machine would wrap a key with, or 'none'."""
    if is_windows():
        return KEYSTORE_DPAPI
    if systemd_creds_available():
        return KEYSTORE_SYSTEMD
    return "none"


def keystore_available() -> bool:
    if is_windows():
        try:
            return dpapi_protect(b"probe") is not None
        except Exception:
            return False
    return systemd_creds_available()


def keystore_unavailable() -> CredError:
    """Why there is no keystore here, and what to do instead.

    One function rather than a copy of this text at every call site. There were
    four copies before, and they had already drifted apart.
    """
    steps = ["Windows uses DPAPI, and needs nothing installed."]
    if is_windows():
        steps.append("DPAPI is here but refused to answer. Run: cred doctor")
    else:
        version = systemd_version()
        line = "Linux uses systemd-creds, and needs systemd 256 or newer."
        if version is None:
            line += " This machine is not running systemd."
        elif version < 256:
            line += f" This machine has systemd {version}."
        else:
            # New enough, so the version is not the problem. Say what is,
            # rather than repeating a requirement this machine already meets.
            line += (f" This machine has systemd {version}, but "
                     f"{SYSTEMD_CREDENTIALS_SOCKET} did not answer.")
        steps.append(line)
    steps += [
        "Otherwise, put a passphrase on the key file itself:",
        "  age -p -a -o identity.age identity.txt",
        f"  mv identity.age '{cred_home() / 'identity.txt'}'",
        "age will then ask for that passphrase on every cred command, and "
        "cred will not work without a terminal.",
    ]
    return CredError("No OS keystore is available here.", steps, EXIT_BACKEND)


def keystore_protect(data: bytes) -> bytes:
    """Wrap bytes with whatever keystore this machine has."""
    name = keystore_name()
    if name == KEYSTORE_DPAPI:
        return dpapi_protect(data)
    if name == KEYSTORE_SYSTEMD:
        return systemd_creds_protect(data)
    raise keystore_unavailable()


def keystore_unprotect(blob: bytes, protection: str) -> bytes:
    """Unwrap a blob that says which mechanism sealed it.

    A key wrapped elsewhere is a clear refusal rather than a decryption
    failure, because the two have completely different remedies.
    """
    if protection == KEYSTORE_DPAPI:
        return _dpapi_unprotect(blob)
    if protection == KEYSTORE_SYSTEMD:
        if not systemd_creds_available():
            raise CredError(
                "This key is wrapped with systemd-creds and cannot be opened here.",
                ["It opens on the Linux account and machine that wrapped it.",
                 "Unwrap it there with 'cred key unprotect', then copy the "
                 "resulting identity.txt to this machine."],
                EXIT_KEY)
        return systemd_creds_unprotect(blob)
    raise CredError(
        f"This key is wrapped with '{protection or 'an unnamed mechanism'}', "
        "which this machine cannot open.",
        ["Open it where it was wrapped, then: cred key unprotect"],
        EXIT_KEY)


def wrap_identity(text: str) -> str:
    """The wrapped-identity file, byte-identical in shape to the PowerShell one."""
    return dump_json({
        "format": IDENTITY_FORMAT,
        "version": 1,
        "protection": keystore_name(),
        "note": "Wrapped by the OS keystore. Only the account that wrapped it "
                "can open it. Keep a separate backup of the unwrapped key.",
        "data": base64.b64encode(keystore_protect(text.encode("utf-8"))).decode("ascii"),
    })


# -------------------------------------------------------------- 1Password ---
# The key in a 1Password item instead of on disk. Not a keystore by the rules
# above: it is an install rather than part of the OS, and with the desktop app
# it asks (Windows Hello, Touch ID) the first time in a while. That trade is
# deliberate. Unattended use goes through a service account, which `op` picks
# up from OP_SERVICE_ACCOUNT_TOKEN and which never prompts.
#
# The identity file keeps its format and its name. Instead of `data` it holds
# `ref`, an op:// secret reference -- not a secret, so it may go on argv. The
# key itself only ever crosses a pipe: out of `op read` on stdout, into
# `op item create` on stdin as an item template.

ONEPASSWORD = "1password"


def require_op() -> str:
    op = find_executable("op", "CRED_OP_PATH")
    if not op:
        raise CredError(
            "The 1Password CLI ('op') was not found, and your key is in 1Password.",
            ["Install it:  winget install AgileBits.1Password.CLI   "
             "(or: brew install 1password-cli)",
             "Then re-run: cred doctor"],
            EXIT_BACKEND)
    return op


def _onepassword_failed(what: str, err: str) -> CredError:
    return CredError(
        f"1Password did not {what}: {err or 'op exited without saying why'}",
        ["Unlock the 1Password app, and turn on Settings > Developer > "
         "Integrate with 1Password CLI.",
         "For scripts and CI, set OP_SERVICE_ACCOUNT_TOKEN to a service account "
         "that can use this vault. It never prompts.",
         "If op says the item or vault does not exist, the reference is wrong: "
         "cred key link <op://vault/item/password> --force",
         # Not `op whoami`: with the desktop app it says "not signed in"
         # even while every other command works.
         "Check it by hand with: op vault list"],
        EXIT_KEY)


def is_secret_reference(ref: str) -> bool:
    return ref.startswith("op://") and len(ref[len("op://"):].split("/")) >= 3


def age_key_lines(text: str) -> List[str]:
    """The secret-key lines of an age identity, without its comments."""
    return [line.strip() for line in text.splitlines()
            if line.strip().startswith("AGE-SECRET-KEY-")]


def onepassword_read(ref: str) -> str:
    """The age key from a secret reference. In memory only."""
    if not is_secret_reference(ref):
        raise CredError(
            f"Your key file points at 1Password, but '{ref}' is not a secret "
            "reference.",
            ["Point it at the key again: cred key link op://<vault>/<item>/password"],
            EXIT_KEY)
    rc, out, err = _run([require_op(), "read", "--no-newline", ref])
    if rc != 0:
        raise _onepassword_failed(f"hand over your key ({ref})", err)
    text = out.decode("utf-8")
    if not age_key_lines(text):
        raise CredError(
            f"'{ref}' does not hold an age key.",
            ["It should start with AGE-SECRET-KEY-. Check the vault, item and "
             "field, and that the field is the item's password."],
            EXIT_KEY)
    return text + "\n"


def onepassword_store(key: str, vault: Optional[str], title: str,
                      notes: str) -> str:
    """Create a Password item holding `key`, and return its secret reference.

    The template goes on stdin: `op` documents assignment arguments as visible
    to other processes, and a template as the way to pass a secret. The
    reference uses IDs rather than names, so renaming the item or its vault
    does not break it.
    """
    template = {
        "title": title,
        "category": "PASSWORD",
        "fields": [
            {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD",
             "label": "password", "value": key},
            {"id": "notesPlain", "type": "STRING", "purpose": "NOTES",
             "label": "notesPlain", "value": notes},
        ],
    }
    argv = [require_op(), "item", "create", "--format", "json"]
    if vault:
        argv += ["--vault", vault]
    rc, out, err = _run(argv + ["-"], json.dumps(template).encode("utf-8"))
    if rc != 0:
        raise _onepassword_failed("store your key", err)
    item = json.loads(out.decode("utf-8"))
    return f"op://{item['vault']['id']}/{item['id']}/password"


def onepassword_pointer(ref: str) -> str:
    """The identity file for a key held in 1Password. Same shape both sides."""
    return dump_json({
        "format": IDENTITY_FORMAT,
        "version": 1,
        "protection": ONEPASSWORD,
        "note": "The key is in 1Password. This file only says where.",
        "ref": ref,
    })


def identity_reference(path: Path) -> Optional[str]:
    """The op:// reference a 1Password identity file holds, else None."""
    if identity_protection(path) != ONEPASSWORD:
        return None
    return str(json.loads(read_text(path)).get("ref") or "")


# ------------------------------------------------------- PSCredential XML ---
# Export-Clixml is plain XML in which a SecureString is a DPAPI blob in hex --
# exactly what ConvertFrom-SecureString emits. That makes the PowerShell
# migration formats readable and writable from here, so the CLI does not have to
# hand part of its job to another runtime.

_CLIXML_NS = "http://schemas.microsoft.com/powershell/2004/04"


def dpapi_hex_to_text(hex_text: str) -> str:
    blob = bytes.fromhex(hex_text.strip())
    return _dpapi_unprotect(blob).decode("utf-16-le")


def text_to_dpapi_hex(text: str) -> str:
    return dpapi_protect(text.encode("utf-16-le")).hex()


def read_clixml_credential(path: Path):
    """Return (username, secret) from an Export-Clixml file, or None.

    Handles the two shapes people actually have: a PSCredential, and a bare
    SecureString (which has no username).
    """
    import xml.etree.ElementTree as ET

    try:
        root = ET.parse(str(path)).getroot()
    except ET.ParseError:
        return None

    def tag(el):
        return el.tag.split("}")[-1]

    # A bare SecureString: <Objs><SS>hex</SS></Objs>
    for child in root:
        if tag(child) == "SS" and child.text:
            return None, dpapi_hex_to_text(child.text)

    # A PSCredential: <Obj><Props><S N="UserName"/><SS N="Password"/></Props></Obj>
    for obj in root.iter():
        if tag(obj) != "Props":
            continue
        user = None
        secret = None
        for prop in obj:
            name = prop.attrib.get("N")
            if tag(prop) == "S" and name == "UserName":
                user = prop.text or ""
            elif tag(prop) == "SS" and name == "Password" and prop.text:
                secret = dpapi_hex_to_text(prop.text)
        if secret is not None:
            return user, secret
    return None


def write_clixml_credential(path: Path, user: str, secret: str) -> None:
    """Write a PSCredential that Import-Clixml reads back natively."""
    from xml.sax.saxutils import escape

    xml = (
        '<Objs Version="1.1.0.1" xmlns="{ns}">\r\n'
        '  <Obj RefId="0">\r\n'
        '    <TN RefId="0">\r\n'
        '      <T>System.Management.Automation.PSCredential</T>\r\n'
        '      <T>System.Object</T>\r\n'
        '    </TN>\r\n'
        '    <ToString>System.Management.Automation.PSCredential</ToString>\r\n'
        '    <Props>\r\n'
        '      <S N="UserName">{user}</S>\r\n'
        '      <SS N="Password">{pw}</SS>\r\n'
        '    </Props>\r\n'
        '  </Obj>\r\n'
        '</Objs>'
    ).format(ns=_CLIXML_NS, user=escape(user), pw=text_to_dpapi_hex(secret))
    write_private_text(path, xml)

# ------------------------------------------------------------------ config ---

def find_project_root(start: Optional[Path] = None) -> Optional[Path]:
    d = (start or Path.cwd()).resolve()
    if d.is_file():
        d = d.parent
    while True:
        if (d / CREDS_DIR / CONFIG_NAME).is_file():
            return d
        if d.parent == d:
            return None
        d = d.parent


def registry_path() -> Path:
    return cred_home() / "projects.json"


def read_registry() -> Dict[str, Any]:
    p = registry_path()
    if not p.is_file():
        return {"version": CONFIG_VERSION, "projects": {}}
    # Read outside the try: only a parse failure means "not valid JSON".
    text = read_text_checked(p, "project registry")
    try:
        reg = json.loads(text)
    except Exception as exc:
        raise CredError(f"The project registry at '{p}' is not valid JSON.",
                        ["Inspect it, or delete it and re-run 'cred init' "
                         "in each project."], EXIT_CORRUPT) from exc
    reg.setdefault("projects", {})
    return reg


def write_registry(reg: Dict[str, Any]) -> None:
    p = registry_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    restrict_path(p.parent)
    write_text_atomic(p, dump_json(reg))


def register_project(name: str, path: Path) -> None:
    reg = read_registry()
    reg["projects"][name] = {"path": str(path.resolve())}
    write_registry(reg)


def registered_path(name: str) -> Optional[Path]:
    """Where the registry thinks `name` lives, if it knows at all."""
    entry = read_registry()["projects"].get(name)
    if not entry or not entry.get("path"):
        return None
    return Path(str(entry["path"]))


def is_store_root(path: Path) -> bool:
    return (path / CREDS_DIR / CONFIG_NAME).is_file()


def reconcile_project_registration(project: "Project") -> Dict[str, str]:
    """Make this machine's registry agree with the project in front of us.

    The registry is a cache -- name -> path -- and the repository is the
    authority: `config.json` and the store travel with the folder and never
    record where they are. A clone or a rename therefore leaves the cache
    empty or stale, and every `cred get <project>/<key>` fails while the
    unqualified form from inside the folder still works.

    Healing is safe exactly when it is unambiguous. If the name is registered
    to a *different* directory that is itself a store, two clones are
    competing for one name; picking a winner here would silently re-point the
    other one, so that case is reported and nothing is written.

    This is reached from `cred doctor`, not from the read path, on purpose:
    `projects.json` is written without a lock, so healing on every `cred get`
    would be last-writer-wins between concurrent processes.
    """
    root = project.root.resolve()
    known = registered_path(project.name)

    if known is None:
        register_project(project.name, root)
        return {"status": "Fixed",
                "detail": f"Registered '{project.name}' -> {root}", "fix": ""}

    try:
        same = known.resolve() == root
    except OSError:
        same = False
    if same:
        return {"status": "Ok", "detail": str(root), "fix": ""}

    if is_store_root(known):
        return {"status": "Warn",
                "detail": f"'{project.name}' is registered to '{known}', "
                          "which is also a store.",
                "fix": f"cred project rm {project.name}, then re-run here"}

    register_project(project.name, root)
    return {"status": "Fixed",
            "detail": f"Updated '{project.name}' -> {root}", "fix": ""}


def existing_credential_count(root: Path) -> int:
    """How much a store would lose to `cred init --force`, without the key.

    `config.json` is plaintext, so the declared set is always countable; the
    store is consulted only as a best effort on top of it. Deliberately
    conservative in the safe direction -- a store nobody here can decrypt
    counts as whatever the config declares -- so losing your key does not also
    take away your ability to start over.
    """
    if not (root / CREDS_DIR / CONFIG_NAME).is_file():
        return 0
    try:
        project = Project(root)
    except CredError:
        return 0
    count = len(project.config.get("credentials") or {})
    try:
        count = max(count, len(read_values(project)))
    except CredError:
        pass
    return count


def split_reference(ref: str) -> Tuple[Optional[str], Optional[str]]:
    """'proj/key' -> ('proj','key'); 'key' -> (None,'key'). Keys cannot hold '/'."""
    if "/" in ref:
        proj, _, key = ref.partition("/")
        return (proj or None), (key or None)
    return None, (ref or None)


def valid_key_name(name: Optional[str]) -> bool:
    import re
    return bool(name) and bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", name))


def valid_env_name(name: Optional[str]) -> bool:
    """Is this a name a shell can actually export?

    Asked by both writers of a declaration. Nothing used to ask it at all,
    which `read_options` made visible: an option that wants a value but is
    followed by another flag becomes True rather than eating it, so
    `cred add x/y --env --stdin` stored the *string* "True" as the variable
    name -- a declaration no shell can set and no `cred exec` can inject,
    written into a committed file without complaint.

    Peer of Test-CredEnvName.
    """
    import re
    return bool(name) and isinstance(name, str) and \
        bool(re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name))


def assert_env_name(name: Any, option: str) -> str:
    """valid_env_name, with the refusal both writers should give."""
    if not valid_env_name(name):
        raise CredError(
            f"'{name}' is not a usable environment variable name.",
            ["Use letters, digits and underscore, not starting with a digit "
             "-- e.g. LICSERVER_PASSWORD.",
             f"{option} needs a value; it does not take the next option as one."],
            EXIT_USAGE)
    return str(name)


class Project:
    def __init__(self, root: Path):
        self.root = root
        self.creds_dir = root / CREDS_DIR
        self.config_path = self.creds_dir / CONFIG_NAME
        self.config = read_config(self.config_path)
        self.name = self.config["project"]
        self.store_path = self.creds_dir / self.config["store"]


def read_config(path: Path) -> Dict[str, Any]:
    try:
        text = read_text_checked(path, "project config")
    except FileNotFoundError:
        raise CredError(f"'{path.parent.parent}' has no .creds/config.json.",
                        [f"Create one with: cd '{path.parent.parent}'; cred init"],
                        EXIT_NOT_FOUND)
    try:
        cfg = json.loads(text)
    except Exception as exc:
        raise CredError(f"'{path}' is not valid JSON.",
                        ["Fix the syntax, or restore it: "
                         "git checkout HEAD -- .creds/config.json"],
                        EXIT_CORRUPT) from exc

    if cfg.get("version", CONFIG_VERSION) > CONFIG_VERSION:
        raise CredError(
            f"'{path}' was written by a newer version of cred "
            f"(config version {cfg['version']}).",
            ["Update cred, then try again."], EXIT_CORRUPT)

    prov = get_provider(cfg.setdefault("provider", "age"))   # fail fast on a typo

    cfg.setdefault("version", CONFIG_VERSION)
    cfg.setdefault("project", path.parent.parent.name)
    # From the provider, not hardcoded: a project with no 'store' key used to
    # resolve to one filename here and another in PowerShell, so the two
    # implementations opened different files for the same repository.
    cfg.setdefault("store", prov["store_file"])
    cfg.setdefault("recipients", [])
    cfg.setdefault("credentials", {})
    return cfg


def resolve_project(name: Optional[str] = None,
                    path: Optional[str] = None) -> Project:
    """Name from the registry, an explicit path, $CRED_PROJECT, or the cwd."""
    if path:
        root = find_project_root(Path(path)) or Path(path)
        if not (root / CREDS_DIR / CONFIG_NAME).is_file():
            raise CredError(f"'{root}' has no .creds/config.json.",
                            [f"Create one with: cd '{root}'; cred init"],
                            EXIT_NOT_FOUND)
        return Project(root)

    if name:
        reg = read_registry()
        entry = reg["projects"].get(name)
        if entry:
            candidate = Path(entry["path"])
            if not candidate.is_dir():
                raise CredError(
                    f"Project '{name}' is registered at '{candidate}', "
                    "but that directory no longer exists.",
                    ["If you moved or renamed it: cd <new-location>; cred doctor",
                     f"Or forget it: cred project rm {name}"], EXIT_NOT_FOUND)
            return Project(find_project_root(candidate) or candidate)
        if Path(name).is_dir():
            root = find_project_root(Path(name))
            if root:
                return Project(root)
        known = sorted(reg["projects"])
        raise CredError(
            f"No project named '{name}'.",
            [f"Known projects: {', '.join(known)}" if known
             else "You have no projects yet.",
             "List them with: cred project list",
             f"Create this one: cd <repo>; cred init --project {name}"],
            EXIT_NOT_FOUND)

    if os.environ.get("CRED_PROJECT"):
        return resolve_project(name=os.environ["CRED_PROJECT"])

    root = find_project_root()
    if not root:
        raise CredError(
            "No credential store found for the current directory.",
            ["Create one here:  cred init",
             "Or name a project: cred <command> <project>/<key>",
             "Or point at one:   CRED_PROJECT=<project-name-or-path>"],
            EXIT_NOT_FOUND)
    return Project(root)


# ------------------------------------------------------------------- store ---

class StoreLock:
    """Exclusive write lock on .creds/.lock.

    Same protocol as the PowerShell side, including the important part: the
    lock file is created once and never deleted. Deleting it on release is racy
    -- a waiter can hold a handle to a file already pending deletion while a
    third process creates a fresh one under the same name, so two processes both
    believe they hold the lock and one loses its update.
    """

    def __init__(self, creds_dir: Path, timeout: float = 60.0):
        self.path = creds_dir / LOCK_NAME
        self.timeout = timeout
        self._fh = None

    def __enter__(self) -> "StoreLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout
        delay = 0.015
        while True:
            try:
                self._fh = open(self.path, "a+b")
                self._acquire(self._fh)
                return self
            except OSError:
                if self._fh:
                    self._fh.close()
                    self._fh = None
                if time.monotonic() >= deadline:
                    raise CredError(
                        "Another cred process is holding the write lock "
                        "for this project.",
                        ["Wait a moment and retry.",
                         f"If nothing else is running, delete the stale lock: "
                         f"rm '{self.path}'"],
                        EXIT_LOCKED)
                time.sleep(delay)
                delay = min(delay * 2, 0.25)

    @staticmethod
    def _acquire(fh) -> None:
        if is_windows():
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def __exit__(self, *exc) -> None:
        if not self._fh:
            return
        try:
            if is_windows():
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            self._fh.close()
            self._fh = None


def read_values(project: Project) -> Dict[str, Dict[str, str]]:
    """Decrypt the store. Lock-free: every write is an atomic replace."""
    if not project.store_path.is_file():
        return {}
    cipher = project.store_path.read_bytes()
    if not cipher:
        return {}
    prov  = get_provider(project.config["provider"])
    plain = prov["decrypt"](cipher, project.store_path, project.config)
    try:
        data = json.loads(plain.decode("utf-8"))
    except Exception as exc:
        raise CredError(
            "The store decrypted, but its contents are not valid JSON.",
            [f"Restore it from git: git checkout HEAD -- '{project.store_path}'",
             "Or start over: cred init --force"], EXIT_CORRUPT) from exc
    return data.get("values") or {}


def write_values(project: Project, values: Dict[str, Any]) -> None:
    """Encrypt, stage, prove it decrypts, then replace. Caller holds the lock."""
    payload = json.dumps({"version": STORE_VERSION, "values": values},
                         separators=(",", ":"), ensure_ascii=False)
    plain = payload.encode("utf-8")
    prov = get_provider(project.config["provider"])
    cipher = prov["encrypt"](plain, list(project.config.get("recipients") or []),
                             project.config)

    staged = stage_bytes(project.store_path, cipher)
    try:
        try:
            verify = prov["decrypt"](cipher, staged, project.config)
        except CredError:
            verify = b""
        if verify != plain:
            raise CredError(
                "The new store encrypted, but you could not decrypt it again, "
                "so it was not saved.",
                ["You are probably not one of this project's recipients.",
                 "Check with: cred recipients",
                 "Add yourself: cred recipients add $(cred keygen --show)"],
                EXIT_KEY)
        commit_staged(staged, project.store_path)
    finally:
        if staged.exists():
            staged.unlink(missing_ok=True)


def write_config(project: Project) -> None:
    write_text_atomic(project.config_path, dump_json(project.config))


def update_store(project: Project, mutate) -> None:
    """Read-modify-write under the project's exclusive lock."""
    with StoreLock(project.creds_dir):
        # Re-read inside the lock: another process may have added a recipient
        # or a definition since we resolved the project.
        project.config = read_config(project.config_path)
        project.store_path = project.creds_dir / project.config["store"]
        values = read_values(project)
        mutate(values, project)
        write_values(project, values)
        write_config(project)


def update_config(project: Project, mutate) -> None:
    """Read-modify-write the declarations alone, under the same lock.

    The peer of update_store for what lives in config.json and nowhere else.
    It takes the same lock, because a declaration and a value are one
    credential split across two files and a writer of either half racing a
    writer of the other is how they come apart. What it does *not* do is
    decrypt: no provider runs, no recipient list is consulted, the store file
    is not read and not rewritten.

    That is the point rather than an optimisation. Editing what a credential
    is *for* is not privileged the way reading it is, so it works with no key
    on the machine, and from someone who is not a recipient. It also cannot
    lose a secret by failing partway: the only file it can damage is the one
    git has a copy of.

    Peer of Update-CredProjectConfig.
    """
    with StoreLock(project.creds_dir):
        project.config = read_config(project.config_path)
        project.store_path = project.creds_dir / project.config["store"]
        mutate(project.config, project)
        write_config(project)


def set_credential(project: Project, key: str, secret: str,
                   user: Optional[str] = None, is_file: bool = False,
                   filename: str = "", encoding: Optional[str] = None,
                   env_secret: Optional[str] = None,
                   env_user: Optional[str] = None,
                   description: Optional[str] = None) -> Dict[str, Any]:
    """Write one credential: its store entry and its plaintext declaration.

    The single answer to what a credential looks like once written -- its
    kind, the entry that holds it, and the declaration that has to stay in
    step with the entry. `cred add` and `cred import` both come through here.

    They did not always. When `cred import` carried its own copy it stopped
    clearing `filename`, so importing over a file credential left the name of
    a file that was no longer there in a committed, readable config -- exactly
    the lie the `kind == "file"` branch below exists to prevent. The
    PowerShell peer never had that bug because `Import-Cred` calls `Set-Cred`,
    which is the one writer on that side too.

    Returns {"created": bool, "kind": str}. Peer of Set-Cred.
    """
    result: Dict[str, Any] = {"created": False, "kind": "secret"}

    def mutate(values, proj):
        existing = values.get(key)
        result["created"] = existing is None
        # A file is declared by the caller; otherwise a username -- given now
        # or already in the store -- is what makes it a pair.
        kind = "file" if is_file else (
            "userpass" if (user or (existing and "user" in existing)) else "secret")
        result["kind"] = kind

        entry: Dict[str, str] = {}
        if kind == "userpass":
            entry["user"] = user or (existing or {}).get("user", "")
        entry["secret"] = secret
        if encoding:
            entry["encoding"] = encoding
        values[key] = entry

        defs = proj.config.setdefault("credentials", {})
        d = defs.setdefault(key, {})
        d["type"] = kind
        d.setdefault("env", env_names(key, kind))
        if kind == "file":
            # A file has no environment representation, and the leftovers of a
            # previous type would be a lie in a committed, readable file.
            d["env"] = {}
            d["filename"] = filename
        else:
            d.pop("filename", None)
            if kind == "userpass" and "user" not in d["env"]:
                d["env"]["user"] = env_names(key, kind)["user"]
            if env_secret:
                d["env"]["secret"] = assert_env_name(env_secret, "--env")
            if env_user:
                d["env"]["user"] = assert_env_name(env_user, "--env-user")
        if description:
            d["description"] = str(description)

    update_store(project, mutate)
    return result


def set_metadata(project: Project, key: str,
                 description: Optional[str] = None,
                 clear_description: bool = False,
                 env_secret: Optional[str] = None,
                 env_user: Optional[str] = None) -> Dict[str, Any]:
    """Edit one credential's declaration without touching its value.

    `--desc` could always write a description, but only by writing a secret
    along with it: the entry set_credential builds is the whole entry and not
    a patch, so fixing a typo in a description meant re-supplying the
    password. That is a bad trade twice over -- it needs the key for a change
    that is not secret, and a mistyped re-entry silently replaces the
    credential with whatever was typed, which nothing afterwards can tell from
    a deliberate rotation.

    So this is the writer for the half of a credential that is not secret,
    and it goes through update_config: the store is never opened.

    What it will not do is edit `type`, `filename`, or the key itself. Those
    describe what is in the store, and changing one here would make the
    declaration disagree with the value it declares -- `cred doctor`'s job is
    to find that, not this function's to create it.

    Returns {"kind": str, "changed": [(field, value), ...]}. The list is
    ordered as applied and empty only if nothing was asked for, which the
    caller has already refused. Peer of Set-CredMetadata.
    """
    if description is not None and clear_description:
        raise CredError(
            "--desc and --clear-desc ask for opposite things.",
            ["Pass one or the other."], EXIT_USAGE)
    if description is None and not clear_description \
            and env_secret is None and env_user is None:
        raise CredError(
            f"Nothing to change on '{project.name}/{key}'.",
            ["Say what to set: --desc <text>, --clear-desc, --env <NAME> "
             "or --env-user <NAME>.",
             f"See what it holds now: cred list {project.name}"],
            EXIT_USAGE)

    result: Dict[str, Any] = {"kind": "", "changed": []}

    def mutate(config, proj):
        defs = config.setdefault("credentials", {})
        d = defs.get(key)
        if d is None:
            raise CredError(
                f"'{proj.name}/{key}' is not declared in {CREDS_DIR}/{CONFIG_NAME}.",
                [f"See what is: cred list {proj.name}",
                 f"Create it: cred add {proj.name}/{key}"],
                EXIT_NOT_FOUND)

        kind = str(d.get("type") or "secret")
        result["kind"] = kind
        changed = result["changed"]

        # A file credential has no environment representation at all -- see
        # set_credential, which empties the map for exactly that reason. Naming
        # a variable for one would be a declaration `cred exec` then ignores.
        if kind == "file" and (env_secret is not None or env_user is not None):
            raise CredError(
                f"'{proj.name}/{key}' is a file credential, "
                "so it has no environment variable.",
                ["A file is read back with: "
                 f"cred get {proj.name}/{key} --out <path>",
                 "Only --desc and --clear-desc apply to it."],
                EXIT_USAGE)
        if kind != "userpass" and env_user is not None:
            raise CredError(
                f"'{proj.name}/{key}' is a {kind}, so it has no username half.",
                ["--env-user applies to a userpass credential.",
                 f"Make it one: cred add {proj.name}/{key} --user <name>"],
                EXIT_USAGE)

        if env_secret is not None:
            env = d.setdefault("env", {})
            env["secret"] = assert_env_name(env_secret, "--env")
            changed.append(("env.secret", env["secret"]))
        if env_user is not None:
            env = d.setdefault("env", {})
            env["user"] = assert_env_name(env_user, "--env-user")
            changed.append(("env.user", env["user"]))
        if description is not None:
            d["description"] = str(description)
            changed.append(("description", d["description"]))
        if clear_description:
            # Idempotent: clearing what is already absent is not an error, it
            # is the state being asked for.
            d.pop("description", None)
            changed.append(("description", ""))

    update_config(project, mutate)
    return result


def env_names(key: str, kind: str = "secret",
              env: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """The environment variable names a credential maps to.

    The single home of the naming convention. It used to be written out five
    times here and three times in the PowerShell peer, and the copies
    disagreed: a userpass entry whose definition carried no `env` map became
    KEY_PASSWORD here and a bare KEY there, so `cred exec` injected a
    different variable name depending on which implementation you ran.

    A file credential maps to nothing, by design.
    """
    if kind == "file":
        return {}
    import re
    slug = re.sub(r"[^A-Za-z0-9]", "_", key).upper()
    if kind == "userpass":
        names = {"user": f"{slug}_USER", "secret": f"{slug}_PASSWORD"}
    else:
        names = {"secret": slug}
    # An explicit mapping in config.json wins over the convention.
    for field, value in (env or {}).items():
        if field in ("user", "secret") and value:
            names[field] = str(value)
    return names



def entry_kind(entry: Dict[str, Any], definition: Optional[Dict[str, Any]]) -> str:
    """The type of a credential, trusting the store over the config.

    `encoding` is only ever set by the file importer, so a store that has
    outlived its config.json still reports the right kind.

    The store only wins where it has something to say. `cred list` runs
    without decrypting and therefore without an entry at all, so a declared
    credential must still report its own type rather than defaulting to
    'secret'.
    """
    if "encoding" in entry:
        return "file"
    if "user" in entry:
        return "userpass"
    declared = (definition or {}).get("type")
    if declared in ("secret", "userpass", "file"):
        return str(declared)
    return "secret"


def resolve_entry(key: str, entry: Dict[str, Any],
                  definition: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Everything a caller needs to know about one credential, decided once.

    The peer of Resolve-CredEntry in src/Cred/Private/Entry.ps1. Callers must
    not re-derive any of this; a new credential type should be one edit here
    rather than one at every command that touches a store.
    """
    kind = entry_kind(entry, definition)
    # Only the value-bearing fields. Bookkeeping like `encoding` must never
    # become a field, and must never become an environment variable.
    fields = {f: str(entry[f]) for f in ("user", "secret") if f in entry}

    is_binary = entry.get("encoding") == "base64"
    filename = ""
    if kind == "file":
        filename = str((definition or {}).get("filename") or "")

    names = env_names(key, kind, (definition or {}).get("env"))
    env_vars = {names[f]: v for f, v in fields.items() if f in names}

    # A file credential has no env mapping, so that column would be empty
    # where the interesting fact -- which file it was -- fits neatly.
    display = (f"file: {filename}" if kind == "file" and filename
               else ", ".join(names.values()))

    return {"key": key, "kind": kind, "entry": entry, "fields": fields,
            "is_binary": is_binary, "filename": filename,
            "env_names": names, "env_vars": env_vars, "display": display}


def entry_bytes(view: Dict[str, Any], field: str = "secret",
                project_name: Optional[str] = None) -> bytes:
    """The exact bytes of a credential, whatever kind it is.

    A file credential comes back as the bytes that were imported. Anything
    else is the requested field as UTF-8, with no trailing newline.
    """
    if view["kind"] == "file":
        return decode_file_content(view["entry"])
    if field not in view["fields"]:
        label = f"{project_name}/{view['key']}" if project_name else view["key"]
        raise CredError(f"'{label}' has no '{field}' field.",
                        [f"It has: {', '.join(view['fields'])}"], EXIT_NOT_FOUND)
    return str(view["fields"][field]).encode("utf-8")


# Every write re-encrypts the whole store, so a large file is not just its own
# cost -- it is paid again on every unrelated `cred add`. Certificates and keys
# are kilobytes; anything past this is a sign the store is the wrong home.
MAX_FILE_BYTES = 1024 * 1024


def encode_file_content(data: bytes) -> Tuple[str, Optional[str]]:
    """(text-for-the-store, encoding) for a file's exact bytes.

    Text stays text so the value is still greppable once decrypted and diffs
    sensibly; anything that is not clean UTF-8 goes to base64. NUL forces
    base64 too -- it decodes fine but is not text by any useful definition.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or "\x00" in text:
        import base64
        return base64.b64encode(data).decode("ascii"), "base64"
    return text, None


def decode_file_content(entry: Dict[str, Any]) -> bytes:
    """The exact bytes that were imported. Inverse of encode_file_content."""
    value = str(entry.get("secret", ""))
    if entry.get("encoding") == "base64":
        import base64
        import binascii
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CredError(
                "This credential's stored content is not valid base64.",
                ["The store decrypted, so this is corruption inside it.",
                 "Restore it from git: git checkout HEAD -- .creds/"],
                EXIT_CORRUPT) from exc
    return value.encode("utf-8")


def write_private_file(path: Path, data: bytes) -> None:
    """Write bytes to a new file only this user can read.

    Permissions are applied to the staged file before it is put in place, so
    there is no window in which the content exists world-readable.
    """
    tmp = stage_bytes(path, data)
    try:
        restrict_path(tmp)
        commit_staged(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    # restrict_path is best effort by design. If it quietly failed on the staged
    # file, this is the published file's second chance.
    restrict_path(path)


def write_private_text(path: Path, text: str) -> None:
    """write_private_file for text. Peer of Write-CredPrivateFileText."""
    write_private_file(path, text.encode("utf-8"))


def entry_view(name: str, project_name: Optional[str] = None,
               path: Optional[str] = None) -> Dict[str, Any]:
    """A reference such as 'acme-api/db' resolved all the way to one entry.

    Split the name, open the store, prove the credential exists, say what it
    is. Every single-credential path wants exactly this, and the order matters:
    entry_or_raise before resolve_entry, so a missing key gets the message with
    the near-miss hint. Peer of Get-CredEntryView in Private/Store.ps1.

    The decrypted values come back too, for a caller with more to ask.
    """
    proj_ref, key = split_reference(name)
    project = resolve_project(project_name or proj_ref, path)
    values = read_values(project)
    entry = entry_or_raise(project, key, values)
    defs = project.config.get("credentials") or {}
    return {"key": key, "project": project, "values": values,
            "view": resolve_entry(key, entry, defs.get(key))}


def read_value(name: str, project_name: Optional[str] = None,
               path: Optional[str] = None,
               field: str = "secret") -> Dict[str, Any]:
    """One credential's bytes, together with what it is.

    For a caller that has to decide how to write a value out: a `file`
    credential is written raw, everything else as text, and binary content must
    not go to a terminal at all. One call, one decryption, so the CLI does not
    have to resolve stores itself. Peer of Read-CredValue.
    """
    resolved = entry_view(name, project_name, path)
    view = resolved["view"]
    return {"project": resolved["project"].name,
            "key": resolved["key"],
            "kind": view["kind"],
            "is_binary": bool(view["is_binary"]),
            "bytes": entry_bytes(view, field, resolved["project"].name)}


# A partial reveal shows this many characters at the end. Anything at or
# under twice that many characters reveals nothing at all, so a short secret
# cannot have most of itself exposed through the "boundary" it supposedly
# keeps hidden.
MASK_BOUNDARY = 3
MASK_FILL = "*" * 8


def mask_value(text: str) -> str:
    """A partial reveal: a few trailing characters and the length, nothing
    else.

    Suffix rather than prefix: many secrets carry a format prefix (`sk_live_`,
    `ghp_`) that is already public knowledge, so a prefix reveal would give
    away less than it looks like while a suffix reveal is the credit-card-UX
    convention a reader actually recognises. Enough for a caller to eyeball
    which credential this is -- prod key vs. test key, the right rotation vs.
    the old one -- without ever holding a value that would work as the
    credential. Peer of ConvertTo-CredMaskedValue in
    src/Cred/Public/Get-Cred.ps1.
    """
    n = len(text)
    plural = "" if n == 1 else "s"
    if n <= MASK_BOUNDARY * 2:
        return f"{MASK_FILL} ({n} character{plural})"
    return f"{MASK_FILL}{text[-MASK_BOUNDARY:]} ({n} character{plural})"


def value_stat(text: str) -> str:
    """Length and character composition, no characters at all.

    Enough to catch an empty paste, a stray trailing newline, or a value that
    is obviously not what it should be -- without exposing a single character
    of it. Peer of ConvertTo-CredValueStat in src/Cred/Public/Get-Cred.ps1.
    """
    n = len(text)
    plural = "" if n == 1 else "s"
    if n == 0:
        return "0 characters"
    classes = []
    if any(c.isupper() for c in text):
        classes.append("upper")
    if any(c.islower() for c in text):
        classes.append("lower")
    if any(c.isdigit() for c in text):
        classes.append("digit")
    if any(c.isspace() for c in text):
        classes.append("whitespace")
    if any(not c.isalnum() and not c.isspace() for c in text):
        classes.append("symbol")
    if not classes:
        return f"{n} character{plural}"
    return f"{n} character{plural} — {', '.join(classes)}"


# --------------------------------------------------------- cred get modes ---
# `cred get` can read a value four ways: whole, as a masked shape, as an
# equality test, or as metadata about it. Which one was asked for, whether the
# combination makes sense, whether it means anything for this credential, and
# what each one prints are all rules about credentials rather than about argv
# -- so they live here and both CLIs call them, in three steps because the
# middle one needs the decrypted value and the first one must not wait for it.
# Peers: Resolve-CredReadMode, Assert-CredReadModeApplies and Invoke-CredReadMode
# in src/Cred/Public/Get-Cred.ps1.


READ_MODES = ("full", "partial", "check", "stat")


def resolve_read_mode(reveal: Any = None, check: bool = False,
                      stat: bool = False, out: bool = False) -> str:
    """Which of `cred get`'s mutually exclusive read modes was asked for.

    Always one of READ_MODES. 'full' is the ordinary whole-value path: the
    bare command falls into it and `--reveal full` names it explicitly, so
    both get that path's file handling rather than the refusal in
    assert_read_mode_applies.

    Raises on an unknown --reveal mode, on more than one mode at once, and on
    any of them beside --out, which hands back the exact bytes on purpose.
    """
    reveal_mode = None
    if reveal is not None and reveal is not False:
        reveal_mode = "" if reveal is True else str(reveal).lower()
        if reveal_mode not in ("partial", "full"):
            raise CredError(f"Unknown --reveal mode '{reveal_mode}'.",
                            ["The only modes are: --reveal partial, --reveal full"],
                            EXIT_USAGE)

    asked = [name for name, on in (("reveal", reveal_mode is not None),
                                   ("check", bool(check)),
                                   ("stat", bool(stat))) if on]
    if len(asked) > 1:
        raise CredError(f"--{asked[0]} cannot be combined with --{asked[1]}.",
                        [], EXIT_USAGE)
    if asked and out:
        raise CredError(f"--{asked[0]} cannot be combined with --out.",
                        ["--out writes the exact bytes on purpose; none of "
                         "these give back the working credential."],
                        EXIT_USAGE)
    if not asked:
        return "full"
    if asked[0] == "reveal":
        return "partial" if reveal_mode == "partial" else "full"
    return asked[0]


def assert_read_mode_applies(mode: str, value: Dict[str, Any]) -> None:
    """A restrictive read mode has to mean something for this credential.

    Masking, stat and equality-checking a blob of file content do not. Reading
    it whole does, which is why 'full' is not restrictive and never reaches
    this refusal.
    """
    if mode == "full" or value["kind"] != "file":
        return
    flag = "reveal" if mode == "partial" else mode
    steps = [f"See what it is: cred list {value['project']}"]
    if flag == "reveal":
        steps.append(f"Read it: cred get {value['project']}/{value['key']} "
                     "--out <path>")
    raise CredError(
        f"'{value['project']}/{value['key']}' is a file credential; "
        f"--{flag} does not apply to file content.",
        steps, EXIT_USAGE)


def apply_read_mode(mode: str, value: Dict[str, Any],
                    candidate: Optional[str] = None,
                    to_terminal: bool = False) -> Dict[str, Any]:
    """The exact bytes a read mode writes, and the exit code it implies.

    Returns {"bytes", "newline", "exit_code"}. Bytes rather than text because
    'full' has to hand back file content unchanged: `cred get x > k.pem` must
    produce the file that went in. `newline` says whether a trailing newline is
    permitted at all -- never after file content, whatever the caller asked
    for -- and the caller still decides with -n whether to use the permission.

    `candidate` belongs to 'check' and must have come from stdin, never from
    argv, which would land it in shell history and process listings and defeat
    the entire point. `to_terminal` belongs to 'full': the one thing this
    module cannot know for itself is whether stdout is a terminal, and binary
    content must not be written to one.
    """
    if mode == "full":
        if value["kind"] == "file":
            if value["is_binary"] and to_terminal:
                raise CredError(
                    f"'{value['project']}/{value['key']}' holds binary content.",
                    ["Writing it to a terminal would corrupt it.",
                     f"Write it to a file: cred get "
                     f"{value['project']}/{value['key']} --out <path>"],
                    EXIT_USAGE)
            return {"bytes": value["bytes"], "newline": False,
                    "exit_code": EXIT_OK}
        return {"bytes": value["bytes"], "newline": True, "exit_code": EXIT_OK}

    text = value["bytes"].decode("utf-8")
    if mode == "partial":
        return _readout(mask_value(text), EXIT_OK)
    if mode == "stat":
        return _readout(value_stat(text), EXIT_OK)
    if mode == "check":
        # A missing candidate is the empty string, not None: PowerShell cannot
        # hold a null in a [string] parameter, and the two must agree about an
        # empty secret compared against nothing.
        matched = (candidate or "") == text
        return _readout("match" if matched else "no match",
                        EXIT_OK if matched else EXIT_GENERAL)
    raise CredError(f"Unknown read mode '{mode}'.", [], EXIT_USAGE)


def _readout(text: str, exit_code: int) -> Dict[str, Any]:
    """A text readout as the bytes that go to stdout."""
    return {"bytes": text.encode("utf-8"), "newline": True,
            "exit_code": exit_code}


def read_import_file(spec: str, force: bool = False) -> bytes:
    """The exact bytes of a file being imported as a credential.

    Peer of Read-CredImportFile in Private/Entry.ps1. It lives here rather than
    in the CLI because the size limit is a rule about the store, not about how
    the CLI was invoked.
    """
    path = Path(spec).expanduser()
    if not path.is_file():
        raise CredError(
            f"There is no file at '{path}'.",
            ["Check the path. --file takes the file to import, not its content."],
            EXIT_NOT_FOUND)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise CredError(f"Could not read '{path}': {exc}",
                        ["Check that you have permission to read it."],
                        EXIT_GENERAL)
    if len(data) > MAX_FILE_BYTES and not force:
        raise CredError(
            f"'{path.name}' is {len(data) // 1024} KiB; the limit is "
            f"{MAX_FILE_BYTES // 1024} KiB.",
            ["The whole store is re-encrypted on every write, so a large file "
             "is paid for again on every unrelated 'cred add'.",
             "Keys and certificates are kilobytes. If this really belongs "
             "here: cred add ... --file <path> --force"],
            EXIT_USAGE)
    return data


def export_credential_file(project, view: Dict[str, Any], spec: str,
                           force: bool = False,
                           field: str = "secret") -> Dict[str, Any]:
    """`cred get --out` -- the only path that deliberately writes plaintext.

    It exists because a private key is useless to openssl or nginx as a string
    on stdout. Everything else in cred keeps plaintext off disk; the caller
    says so out loud rather than doing it quietly, which is why this returns
    what happened instead of printing it. Peer of Export-CredFile.
    """
    key = view["key"]
    target = Path(spec).expanduser()
    if target.is_dir():
        target = target / (view["filename"] or key)
    if target.exists() and not force:
        raise CredError(
            f"'{target}' already exists.",
            ["Overwriting a key file is not something to do by accident.",
             "Pass --force if that is what you mean."],
            EXIT_USAGE)

    data = entry_bytes(view, field, project.name)
    write_private_file(target, data)
    return {"file": target, "byte_count": len(data)}


def environment_and_skipped(project: Project, only=None, exclude=None,
                            prefix: str = "") -> Tuple[Dict[str, str], List[str]]:
    """Variables to inject, and the file credentials deliberately left out.

    Both come from one decryption; callers that want to tell the user what was
    skipped should not pay for a second pass over the store.
    """
    values = read_values(project)
    defs = project.config.get("credentials") or {}
    out: Dict[str, str] = {}
    skipped: List[str] = []
    for key, entry in values.items():
        if only and key not in only:
            continue
        if exclude and key in exclude:
            continue
        view = resolve_entry(key, entry, defs.get(key))
        # File credentials are deliberately not injected: the content is a PEM
        # or a certificate, and `export KEY=-----BEGIN...` breaks the shell it
        # is pasted into. `cred get --out` is the way to get one of these.
        if view["kind"] == "file":
            skipped.append(key)
            continue
        for name, value in view["env_vars"].items():
            out[prefix + name] = str(value)
    return out, sorted(skipped)


def entry_or_raise(project: Project, key: Optional[str],
                   values: Dict[str, Any]) -> Dict[str, str]:
    if not key:
        raise CredError("No credential name was given.",
                        ["Use: cred get <project>/<key>"], EXIT_USAGE)
    if key not in values:
        known = sorted(values)
        hint = _nearest(key, known)
        raise CredError(
            f"Project '{project.name}' has no credential named '{key}'.",
            [f"Did you mean '{project.name}/{hint}'?" if hint else "",
             f"It has: {', '.join(known)}" if known
             else "It has no credentials yet.",
             f"Add it with: cred add {project.name}/{key}"],
            EXIT_NOT_FOUND)
    return values[key]


def _nearest(key: str, candidates: List[str]) -> Optional[str]:
    import difflib
    match = difflib.get_close_matches(key.lower(),
                                      [c.lower() for c in candidates], n=1, cutoff=0.7)
    if not match:
        return None
    return next(c for c in candidates if c.lower() == match[0])


# ------------------------------------------------------------------ doctor ---

def health_rows(project: Optional[str] = None,
                path: Optional[str] = None) -> List[Dict[str, str]]:
    """Every `cred doctor` check, in order, as rows.

    The row set and its order *are* the interop contract: `cred doctor` and
    `cred-ps doctor` must report the same checks in the same order and differ
    only in the first row, which names the implementation. That contract had
    no interface on this side -- it was 114 lines inside the CLI, reachable
    only by running a process, and it drifted twice before anything compared
    the two. Peer of Test-CredHealth.

    Each row is {"Check", "Status", "Detail", "Fix"}, where Status is Ok, Warn
    or Fail and a Fix is only advice when something is actually wrong. Deciding
    what to do about a Fail belongs to the caller: this never raises for a
    finding and never picks an exit code.
    """
    rows: List[Dict[str, str]] = []

    def row(check: str, status: str, detail: str, fix: str = "") -> None:
        rows.append({"Check": check, "Status": status, "Detail": detail,
                     "Fix": "" if status == "Ok" else fix})

    row("python", "Ok", f"{sys.version.split()[0]} ({sys.platform})")

    for name in sorted(PROVIDERS):
        available, detail = PROVIDERS[name]["test"]()
        row(f"provider:{name}", "Ok" if available else "Warn", detail,
            PROVIDERS[name]["install_hint"])

    home = cred_home()
    row("cred home", "Ok" if home.is_dir() else "Warn", str(home), "Run: cred init")

    try:
        ident = provider_identity_path(None)
        if ident.is_file():
            row("identity", "Ok", str(ident))
            if path_is_private(ident):
                row("identity permissions", "Ok", "Readable only by you.")
            else:
                row("identity permissions", "Warn",
                    "Other principals can read your key file.",
                    "Run: cred doctor --repair")
            # From the file, not from the platform: a key wrapped on another
            # machine is exactly the case worth being able to see here.
            row("identity protection", "Ok", identity_protection(ident))
            # Only whether op is there: asking it anything could prompt.
            if identity_protection(ident) == ONEPASSWORD:
                op = find_executable("op", "CRED_OP_PATH")
                row("1password", "Ok" if op else "Fail",
                    op or "The 1Password CLI (op) was not found.",
                    "Install it: winget install AgileBits.1Password.CLI")
            keystore = keystore_name()
            row("keystore", "Ok" if keystore != "none" else "Warn",
                keystore if keystore != "none" else "none available here",
                "Run: cred key protect")
            # A key inside a repository is one 'git add -A' from being published.
            if find_project_root(ident.parent):
                row("identity location", "Fail",
                    "Your secret key is inside a repository.",
                    "Move it out of the repo and set CRED_IDENTITY_FILE to "
                    "the new path.")
        else:
            row("identity", "Warn", f"No key at '{ident}'.", "Run: cred keygen")
    except CredError:
        # A provider that keeps its own keyring has no key file to report on.
        row("identity", "Ok", "held by the provider, not by cred")

    try:
        proj = resolve_project(project, path)
    except CredError:
        row("project", "Warn", "Not inside a project (and none named).",
            "Run: cred init")
        # Not an early exit any more: the caller gets every row it would have
        # got, and still sees a Fail found before the project checks -- a key
        # sitting inside a repository is a finding whether or not you are in one.
        return rows

    row("project", "Ok", f"{proj.name} at {proj.root}")

    # The registry is a cache of name -> path that only 'cred init' ever wrote,
    # so a clone or a rename left it stale with no command able to fix it.
    reg = reconcile_project_registration(proj)
    row("registry", reg["status"], reg["detail"], reg["fix"])

    if proj.store_path.is_file():
        row("store", "Ok", str(proj.store_path))
        try:
            n = len(read_values(proj))
            row("decrypt", "Ok", f"{n} credential(s) readable.")
        except CredError as exc:
            row("decrypt", "Fail", exc.message.splitlines()[0],
                "See: cred recipients")
    else:
        row("store", "Warn", f"No store at '{proj.store_path}'.",
            f"Run: cred add {proj.name}/<key>")

    try:
        mine = provider_for(proj.config)["recipient"](proj.config)
    except CredError:
        mine = None
    recipients = proj.config.get("recipients") or []
    if mine and mine in recipients:
        row("recipients", "Ok", f"{len(recipients)} recipient(s); you are one.")
    elif mine:
        row("recipients", "Fail", "Your key is not a recipient of this project.",
            f"Ask a current recipient to run: cred recipients add {mine}")
    else:
        row("recipients", "Warn",
            f"{len(recipients)} recipient(s); could not determine yours.",
            "Run: cred keygen")

    # Git hygiene: the store and config are meant to be committed. A .gitignore
    # that swallows them turns the whole design off without saying so.
    ignored = git_ignores(proj.root, f"{CREDS_DIR}/{CONFIG_NAME}")
    if ignored is True:
        row("git", "Warn",
            ".creds/config.json is gitignored, so it will not travel with the code.",
            "Remove '.creds' from .gitignore -- the store is encrypted and "
            "meant to be committed.")
    elif ignored is False:
        row("git", "Ok", ".creds is committable.")

    return rows
