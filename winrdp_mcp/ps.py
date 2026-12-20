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


_CODEPAGE_CODECS = {
    437: "cp437",
    850: "cp850",
    852: "cp852",
    855: "cp855",
    866: "cp866",
    1251: "cp1251",
    1252: "cp1252",
    65001: "utf-8",
}


def encoding_for_codepage(codepage: int) -> str:
    """Map a Windows code page number to a Python codec name ('' if unknown/unsupported)."""
    try:
        cp = int(codepage)
    except (TypeError, ValueError):
        return ""
    if cp <= 0:
        return ""
    cand = _CODEPAGE_CODECS.get(cp, f"cp{cp}")
    try:
        codecs.lookup(cand)
    except LookupError:
        return ""
    return cand


def local_oem_encoding() -> str:
    """Best-guess non-UTF-8 console codec for the machine this server runs on.

    On Windows this is the active OEM code page (GetOEMCP — cp866 on Russian Windows,
    cp437/cp850 on English); elsewhere it is the process locale preference unless that
    already is UTF-8. Used only as a tie-breaker/fallback when output is not valid UTF-8.
    """
    if os.name == "nt":
        try:
            import ctypes

            cp = int(ctypes.windll.kernel32.GetOEMCP())
            enc = encoding_for_codepage(cp)
            if enc and enc != "utf-8":
                return enc
            return ""
        except Exception:  # noqa: BLE001
            pass
    try:
        pref = locale.getpreferredencoding(False) or ""
    except Exception:  # noqa: BLE001
        return ""
    norm = pref.lower().replace("_", "-")
    return "" if norm in ("utf-8", "utf8", "cp65001") else pref


# Letters frequent in ordinary Russian text, used to choose between plausible single-byte
# decodings (cp866 vs cp1251 both decode almost any high byte to some printable glyph).
_COMMON_RU_LETTERS = frozenset("оеаинтсрвлкмдпуяыьгзбчйхжшюцщэфъ")


def _score_decoded_text(text: str) -> float:
    score = 0.0
    for ch in text:
        o = ord(ch)
        if ch in "\r\n\t ":
            score += 1.0
        elif o < 32:
            score -= 50.0
        elif "Ѐ" <= ch <= "ӿ":
            low = ch.lower()
            score += 6.0 if low in _COMMON_RU_LETTERS else 1.0
            if ch.islower():
                score += 0.5
        elif ch.isalpha():
            score += 2.0 if o < 128 else -1.0
        elif ch in " .,:;-_/\\()[]{}'\"=+@#%&":
            score += 0.5
        elif 0x2500 <= o <= 0x259F:
            score -= 3.0
        elif ch.isprintable():
            score += 0.2
        else:
            score -= 5.0
    return score


def decode_console(data: bytes, encoding: str = "", fallback_encoding: Any = "") -> str:
    """Decode bytes from a remote console/command without crashing on a codepage mismatch.

    Order: BOM (UTF-8/UTF-16), an explicit ``encoding`` / ``WINRDP_CONSOLE_ENCODING``
    override, strict UTF-8 (our PowerShell prologue sets Console.OutputEncoding and
    $OutputEncoding to UTF-8), then a scored guess among non-UTF-8 codepages. The guess
    prefers ``fallback_encoding`` (may be a zero-arg callable invoked lazily — e.g. the
    host's detected OEM code page, so no extra remote round-trip happens for UTF-8 output),
    ``WINRDP_CONSOLE_ENCODING_FALLBACKS``, the local locale/OEM code page, and finally
    cp866/cp1251/cp1252/cp437/cp850/latin-1. Never raises: the last resort is UTF-8 with
    replacement.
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
    if callable(fallback_encoding):
        try:
            fallback_encoding = fallback_encoding() or ""
        except Exception:  # noqa: BLE001
            fallback_encoding = ""
    candidates: list[str] = []
    if fallback_encoding:
        candidates.append(str(fallback_encoding))
    env_fb = os.environ.get("WINRDP_CONSOLE_ENCODING_FALLBACKS", "")
    if env_fb.strip():
        candidates.extend(p.strip() for p in env_fb.split(",") if p.strip())
    try:
        pref = locale.getpreferredencoding(False)
    except Exception:  # noqa: BLE001
        pref = ""
    if pref:
        candidates.append(pref)
    local_oem = local_oem_encoding()
    if local_oem:
        candidates.append(local_oem)
    candidates.extend(["cp866", "cp1251", "cp1252", "cp437", "cp850", "latin-1"])
    best_text: str | None = None
    best_score = float("-inf")
    seen: set[str] = set()
    for cand in candidates:
        key = cand.lower().replace("_", "-")
        if key in seen:
            continue
        seen.add(key)
        try:
            decoded = data.decode(cand)
        except (UnicodeDecodeError, LookupError):
            continue
        score = _score_decoded_text(decoded)
        if best_text is None or score > best_score:
            best_text, best_score = decoded, score
    if best_text is not None:
        return best_text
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
    "$OutputEncoding=[Text.Encoding]::UTF8;"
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
