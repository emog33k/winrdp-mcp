"""PowerShell script building and JSON marshaling helpers.

All structured tools funnel through here so their output is deterministic, machine
parseable, and robust to PowerShell's habit of emitting bare scalars / single objects
where an array is expected.
"""

from __future__ import annotations

import base64
import codecs
import html
import json
import locale
import os
import re
from typing import Any

# PowerShell serializes its non-output streams (progress, information/Write-Host, verbose)
# into stderr as a CLIXML blob that makes stderr unreadable. We lose nothing: Error/Warning
# records become clean stderr, Information (Write-Host) messages are recovered into stdout,
# and only the pure progress-bar noise is dropped.
_CLIXML_MSG = re.compile(r'<S S="(?:Error|Warning)">(.*?)</S>', re.S)
_CLIXML_INFO = re.compile(r'<Obj S="information".*?<ToString>(.*?)</ToString>', re.S)


def _clixml_decode(s: str) -> str:
    s = re.sub(r"_x([0-9A-Fa-f]{4})_", lambda m: chr(int(m.group(1), 16)), s)  # CLIXML char escapes
    return html.unescape(s)


def clean_ps_stderr(stderr: str) -> str:
    """Reduce a PowerShell CLIXML stderr blob to just its Error/Warning text (or '')."""
    if not stderr or "#< CLIXML" not in stderr:
        return stderr
    msgs = _CLIXML_MSG.findall(stderr)
    return _clixml_decode("".join(msgs)).strip() if msgs else ""


def split_ps_streams(stdout: str, stderr: str) -> tuple[str, str]:
    """Recover the useful text from a CLIXML stderr blob without losing anything.

    Returns (stdout, stderr): Error/Warning -> stderr; Information/Write-Host lines that
    aren't already in stdout are appended to stdout; progress noise is dropped.
    """
    if not stderr or "#< CLIXML" not in stderr:
        return stdout, stderr
    new_stderr = clean_ps_stderr(stderr)
    infos = [_clixml_decode(m).strip() for m in _CLIXML_INFO.findall(stderr)]
    extra = [i for i in infos if i and i not in (stdout or "")]
    if extra:
        stdout = ((stdout.rstrip("\r\n") + "\n") if (stdout and stdout.strip()) else "") + "\n".join(extra) + "\n"
    return stdout, new_stderr


def decode_console(data: bytes, encoding: str = "") -> str:
    """Decode bytes from a remote console/command without crashing on a codepage mismatch.

    UTF-8 is preferred (our PowerShell prologue sets Console.OutputEncoding to UTF-8), then a
    UTF-16 BOM, then an explicit ``encoding`` / ``WINRDP_CONSOLE_ENCODING``, then the
    operator locale + common Windows OEM/ANSI codepages. Never raises: the final fallback
    is UTF-8 with replacement so a stray byte can't turn a whole tool call into a traceback.
    """
    if not data:
        return ""
    if data.startswith(codecs.BOM_UTF8):
        return data[len(codecs.BOM_UTF8):].decode("utf-8", "replace")
    if data.startswith(codecs.BOM_UTF16_LE):
        return data[len(codecs.BOM_UTF16_LE):].decode("utf-16-le", "replace")
    if data.startswith(codecs.BOM_UTF16_BE):
        return data[len(codecs.BOM_UTF16_BE):].decode("utf-16-be", "replace")
    enc = (encoding or os.environ.get("WINRDP_CONSOLE_ENCODING", "")).strip()
    if enc and enc.lower() not in ("auto", "utf-8", "utf8"):
        try:
            return data.decode(enc, "replace")
        except LookupError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    candidates: list[str] = []
    pref = locale.getpreferredencoding(False)
    if pref:
        candidates.append(pref)
    env_fb = os.environ.get("WINRDP_CONSOLE_ENCODING_FALLBACKS", "")
    if env_fb.strip():
        candidates.extend(p.strip() for p in env_fb.split(",") if p.strip())
    candidates.extend(["cp866", "cp1251", "cp1252", "latin-1"])
    for cand in candidates:
        try:
            return data.decode(cand)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace")


def cap_output(text: str, limit: int) -> tuple[str, bool, int]:
    """Server-side output cap. Returns (text, truncated, byte_length). limit<=0 = unlimited."""
    raw = text or ""
    nbytes = len(raw.encode("utf-8", "replace"))
    if limit <= 0 or len(raw) <= limit:
        return raw, False, nbytes
    return (raw[:limit] + f"\n... [truncated {len(raw) - limit} chars; "
                          "pass max_output=-1 (or set WINRDP_DEFAULT_MAX_OUTPUT=0) "
                          "for the full output]", True, nbytes)


def encode_command(script: str) -> str:
    """Return a base64 UTF-16LE blob for ``powershell -EncodedCommand``.

    This sidesteps every quoting/escaping problem when shipping a script over SSH or a
    local subprocess where we control the full command line.
    """
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


# Prologue that makes scripts fail loudly and predictably.
_PROLOGUE = (
    "$ErrorActionPreference='Stop';"
    "$ProgressPreference='SilentlyContinue';"
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
)

# Sentinels bracket the JSON payload so we can extract it even if a cmdlet prints
# stray text (banners, warnings) around it.
BEGIN = "<<<WINRDP_JSON_BEGIN>>>"
END = "<<<WINRDP_JSON_END>>>"


def wrap_json(body: str, depth: int = 6) -> str:
    """Wrap a script body so its final expression is emitted as delimited JSON.

    ``body`` should assign its result to ``$result`` (any object/array/scalar).
    """
    return (
        _PROLOGUE
        + "try{"
        + body
        + f";$__j=($result|ConvertTo-Json -Depth {depth} -Compress);"
        + f"Write-Output '{BEGIN}';Write-Output $__j;Write-Output '{END}'"
        + "}catch{"
        + f"Write-Output '{BEGIN}';"
        + "Write-Output (@{error=$_.Exception.Message;"
        + "category=$_.CategoryInfo.Category.ToString();"
        + "target=$_.CategoryInfo.TargetName}|ConvertTo-Json -Compress);"
        + f"Write-Output '{END}'}}"
    )


def wrap_plain(body: str) -> str:
    """Wrap a raw shell body (no JSON): just apply the safety prologue."""
    return _PROLOGUE + body


def parse_json(stdout: str) -> Any:
    """Extract and decode the JSON payload produced by :func:`wrap_json`."""
    start = stdout.find(BEGIN)
    end = stdout.find(END)
    if start == -1 or end == -1:
        raise ValueError(f"No JSON payload in output:\n{stdout.strip()[:2000]}")
    blob = stdout[start + len(BEGIN):end].strip()
    if not blob:
        return None
    return json.loads(blob)


def as_list(value: Any) -> list:
    """PowerShell collapses single-element arrays to a scalar; normalize back to list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


# PowerShell's tokenizer treats Unicode "smart" single quotes as string delimiters, not
# content. Doubling each one is PowerShell's own escape inside a single-quoted literal.
# (The double-quote family U+201C-U+201E is literal inside a single-quoted string, so it
# must NOT be doubled — that would change the value.)
_PS_SINGLE_QUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def ps_string(value: str) -> str:
    """Quote a Python string as a PowerShell single-quoted literal."""
    s = str(value)
    for q in _PS_SINGLE_QUOTES:
        s = s.replace(q, q * 2)
    return "'" + s + "'"


def _harden_dir_statement(admin_sid: str = "S-1-5-32-544") -> str:
    """PowerShell statement that makes ``$d`` owned by Administrators and readable/writable
    ONLY by SYSTEM + Administrators (inheritable, inheritance disabled/removed).

    Taking ownership matters: a local user who pre-created the directory before us is its
    owner, and a Windows owner keeps implicit WRITE_DAC/READ_CONTROL even after a DACL
    change — so a DACL-only fix could still be undone by them. ``icacls /setowner`` must
    succeed; the caller runs this with an elevated token.
    """
    return (
        "$__f=[System.Security.AccessControl.FileSystemRights]::FullControl;"
        "$__i=[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit';"
        "$__t=[System.Security.AccessControl.AccessControlType]::Allow;"
        "$__a=New-Object System.Security.AccessControl.DirectorySecurity;"
        "$__a.SetAccessRuleProtection($true,$false);"
        f"& icacls $d /setowner '*{admin_sid}' /Q *> $null;"
        "if($LASTEXITCODE -ne 0){throw \"setowner failed for $d (rc=$LASTEXITCODE)\"};"
        f"foreach($__s in @('S-1-5-18','{admin_sid}')){{"
        "$__a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("
        "(New-Object System.Security.Principal.SecurityIdentifier($__s)),$__f,$__i,'None',$__t)))};"
        "Set-Acl -LiteralPath $d -AclObject $__a"
    )


def ensure_remote_dirs(*, require_admin: bool = False) -> str:
    """Snippet ensuring the winrdp working directories exist on the box, hardened.

    All four server-managed directories (root/tools/tmp/secure) are locked to SYSTEM +
    Administrators (owner Administrators, protected DACL, no inherited users ACE). This
    closes the ProgramData pre-creation / swap vector for SYSTEM scheduled tasks and cached
    executables (nssm). Interactive-user scripts are placed in a per-run subdirectory with
    its own narrowly-scoped ACL by :func:`winrdp_mcp.elevation.run_in_user_session`.

    When the caller is not an elevated administrator (e.g. a local non-elevated session),
    it only creates the directories: a non-admin cannot change their owner/DACL, and the
    caller cannot register SYSTEM tasks either. Callers that are about to stage secrets or
    run as SYSTEM pass ``require_admin=True`` so the script fails closed instead of leaving
    a directory with inherited ACLs.
    """
    from .config import REMOTE_ROOT, REMOTE_SECURE, REMOTE_TMP, REMOTE_TOOLS

    dirs = [REMOTE_ROOT, REMOTE_TOOLS, REMOTE_TMP, REMOTE_SECURE]
    loop = (
        f"foreach($d in @({','.join(ps_string(x) for x in dirs)})){{"
        "if(-not(Test-Path -LiteralPath $d)){"
        "New-Item -ItemType Directory -Path $d -Force|Out-Null};"
    )
    if require_admin:
        return "$ErrorActionPreference='Stop';" + loop + _harden_dir_statement() + "}"
    return (
        "$ErrorActionPreference='Stop';"
        "$__adm=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]"
        "::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);"
        + loop + "if($__adm){" + _harden_dir_statement() + "}}"
    )
