"""Execution transports: WinRM, SSH, Local, SMB.

Every transport exposes the same tiny surface:

    run_ps(script, timeout)      -> ExecResult      # run PowerShell, return stdout/stderr/rc
    run_cmd(command, timeout)    -> ExecResult      # run a cmd.exe command line
    upload(data, remote_path)    -> None            # push bytes to the box
    download(remote_path)        -> bytes           # pull bytes from the box
    probe()                      -> bool            # is this transport usable right now?
    close()                      -> None

Structured tools build a PowerShell body with :mod:`winrdp_mcp.ps`, call ``run_ps`` and
parse the delimited JSON. Nothing above the transport layer knows *how* the command got
to the box — that is the whole point.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import io
import json
import os
import shlex
import socket
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Optional

from . import config, log, ps
from . import proxy as proxy_mod
from .config import REMOTE_TMP

_log = log.get("transport")

# WinRM per-operation timeouts (seconds). read_timeout must exceed operation_timeout.
WINRM_OP_TIMEOUT = int(os.environ.get("WINRDP_WINRM_OP_TIMEOUT", "180"))
WINRM_READ_TIMEOUT = WINRM_OP_TIMEOUT + 30


@dataclass
class ExecResult:
    stdout: str
    stderr: str
    rc: int

    def __post_init__(self) -> None:
        # Tidy PowerShell CLIXML streams: real Error/Warning text stays in stderr,
        # Write-Host/Information output is recovered into stdout, progress noise is dropped.
        # No-op for plain (non-CLIXML) stderr.
        self.stdout, self.stderr = ps.split_ps_streams(self.stdout, self.stderr)

    @property
    def ok(self) -> bool:
        return self.rc == 0

    def raise_for_status(self, what: str = "command") -> "ExecResult":
        if not self.ok:
            # Box output can echo a secret (a command line, a credential in an error). This
            # message becomes `error: str(e)` handed to the model — scrub known secrets first.
            msg = log.redact((self.stderr or self.stdout or "").strip())
            raise TransportError(f"{what} failed (rc={self.rc}): {msg[:2000]}")
        return self


class TransportError(RuntimeError):
    pass


class DownloadVerificationError(TransportError):
    """A downloaded file's SHA-256 did not match the caller's expected digest."""

    def __init__(self, message: str, *, sha256: str = "", expected: str = "",
                 bytes: int = 0) -> None:
        super().__init__(message)
        self.sha256 = sha256
        self.expected = expected
        self.bytes = bytes


def port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# Upload chunk size (base64 chars) written per AppendAllText call. Two hard limits bound it:
#   1. Command line: pywinrm's run_ps ships the chunk-write script as `powershell
#      -EncodedCommand <b64>` where the script is re-encoded UTF-16LE→base64 (~2.67x). So the
#      command line ≈ (chunk + ~95 scaffolding) * 2.67. At 1600 that's ~4.6k — comfortably
#      under the ~8192 command-line limit (see test_encoded_chunk_command_under_limit). A
#      bigger chunk is NOT safe just because it "looks" ~4k of base64 — the 2.67x expansion is
#      what actually hits the wire.
#   2. Staging recursion: the chunk-write script must stay under _MAX_INLINE_PS or the WinRM
#      transport would try to stage it (uploading via this very loop → recursion). The loop
#      uses _run_ps_inline (never stages) as the primary guard; this headroom is the backstop.
_CHUNK = 1600

# A run_ps script longer than this is staged to a temp .ps1 and run via `-File` instead of
# being packed onto one command line. pywinrm runs `powershell -EncodedCommand <base64>`,
# and the script re-encodes to UTF-16LE base64 (~2.7x). Keep the encoded command well under
# the conservative 8191 cmd-line limit some boxes enforce: 2400 text -> ~6.4k encoded.
# Staging uses the fast file channel (SMB/SFTP), so it stays cheap.
_MAX_INLINE_PS = 2400

# Rough throughput per file channel, MB/s — used ONLY to turn a byte count into a
# human/model-readable "this will take about N minutes" before a transfer starts, so a big
# upload can be refused with a reason instead of blocking in silence. Order-of-magnitude
# figures from observed transfers, not a measurement: `chunked` is _CHUNK bytes per WinRM
# round-trip, which is why it is ~50x slower than SMB and worth warning about.
CHANNEL_MBPS = {"local": 150.0, "smb": 20.0, "sftp": 8.0, "chunked": 0.4}


def _prepare_upload_script(remote_path: str, tmp: str, state: str, digest: str) -> str:
    """Reset mismatched or expired state only for this destination and return its offset."""
    ttl = max(0, min(config.env_int("WINRDP_UPLOAD_TTL_HOURS", 24), 87600))
    return (
        "$ErrorActionPreference='Stop';"
        f"$p={ps.ps_string(remote_path)};$t={ps.ps_string(tmp)};$s={ps.ps_string(state)};"
        "$d=Split-Path $p -Parent;"
        "if($d -and -not(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};"
        f"$want={ps.ps_string(digest)};$have=$null;"
        "if(Test-Path -LiteralPath $s){$have=[IO.File]::ReadAllText($s).Trim()};"
        f"if({ttl} -gt 0 -and [IO.File]::GetLastWriteTimeUtc($t) -lt "
        f"[DateTime]::UtcNow.AddHours(-{ttl})){{$have=$null}};"
        "[IO.File]::Delete($p+'.upload.tmp');"
        "if($have -ne $want){"
        "[IO.File]::Delete($t);"
        "Set-Content -LiteralPath $s -Value $want -Encoding ascii;$off=0"
        "}elseif(Test-Path -LiteralPath $t){$off=(Get-Item -LiteralPath $t).Length}else{$off=0};"
        "Write-Output $off"
    )


def _finalize_upload_script(remote_path: str, tmp: str, state: str, expected_sha256: str) -> str:
    """PowerShell body: decode base64 temp -> gunzip -> verify original SHA-256 -> atomically
    place the destination. Any failure removes temp/state/partial so a retry starts clean."""
    return (
        "$ErrorActionPreference='Stop';"
        f"$p={ps.ps_string(remote_path)};$t={ps.ps_string(tmp)};$s={ps.ps_string(state)};"
        "$u=$p+'.upload.tmp';"
        "try{"
        "$f=[IO.File]::OpenRead($t);try{"
        "$x=[Security.Cryptography.FromBase64Transform]::new();"
        "$cs=[Security.Cryptography.CryptoStream]::new($f,$x,'Read');"
        "$gz=[IO.Compression.GZipStream]::new($cs,[IO.Compression.CompressionMode]::Decompress);"
        "$o=[IO.File]::Create($u);try{$gz.CopyTo($o,65536)}finally{$o.Dispose()}"
        "}finally{if($gz){$gz.Dispose()};if($cs){$cs.Dispose()};"
        "if($x){$x.Dispose()};$f.Dispose()};"
        "$h=(Get-FileHash -LiteralPath $u -Algorithm SHA256).Hash;"
        f"if($h -ne {ps.ps_string(expected_sha256)})"
        "{throw ('upload verification failed: SHA-256 mismatch, got '+$h)};"
        "if([IO.File]::Exists($p)){[IO.File]::Replace($u,$p,[System.Management.Automation.Language.NullString]::Value)}"
        "else{[IO.File]::Move($u,$p)};"
        "Remove-Item -LiteralPath $t,$s -Force"
        "}catch{"
        "Remove-Item -LiteralPath $u,$t,$s -Force -ErrorAction SilentlyContinue;throw"
        "}"
    )


def transfer_eta_seconds(total_bytes: int, channel: str | None) -> float:
    """Rough seconds to move ``total_bytes`` over ``channel`` (None = chunked fallback)."""
    rate = CHANNEL_MBPS.get(channel or "chunked", CHANNEL_MBPS["chunked"])
    return (total_bytes / (1024 * 1024)) / rate


class Transport:
    """Abstract transport."""

    name = "base"
    _console_encoding: str = ""
    _elevated: Optional[bool] = None  # cached: does this session already hold a full token?

    def _fallback_encoding(self) -> str:
        """Codec used only if output is not valid UTF-8 and no explicit override is set."""
        return ""

    def _decode_output(self, data: bytes) -> str:
        return ps.decode_console(data, self._console_encoding,
                                 fallback_encoding=self._fallback_encoding)

    def is_elevated(self) -> bool:
        """True if the current session already runs with a full (elevated) admin token.

        Over WinRM a local admin with LocalAccountTokenFilterPolicy=1 already gets a
        high-integrity token, so scheduled-task SYSTEM elevation is unnecessary — callers
        can run privileged commands directly. Result is cached per transport.
        """
        if self._elevated is None:
            try:
                r = self.run_ps(
                    "if(([Security.Principal.WindowsPrincipal]"
                    "[Security.Principal.WindowsIdentity]::GetCurrent())."
                    "IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
                    "{'ELEV_YES'}else{'ELEV_NO'}",
                    timeout=30, idempotent=True,
                )
                self._elevated = "ELEV_YES" in r.stdout
            except Exception:
                self._elevated = False
        return self._elevated

    def run_ps(self, script: str, timeout: int = 120,
               idempotent: bool = False) -> ExecResult:  # pragma: no cover
        raise NotImplementedError

    def _run_ps_inline(self, script: str, timeout: int = 120,
                       idempotent: bool = False) -> ExecResult:
        """Run a short script WITHOUT the large-script staging path.

        The base :meth:`upload` chunk loop calls this so a transport that stages large
        scripts (WinRM) can never re-enter staging from inside an upload (which would
        recurse forever). Transports that never stage just run it directly.
        """
        return self.run_ps(script, timeout=timeout)

    def run_cmd(self, command: str, timeout: int = 120) -> ExecResult:  # pragma: no cover
        raise NotImplementedError

    def upload_sensitive(self, data: bytes, remote_path: str, timeout: int = 300,
                         progress=None) -> None:
        """Upload secret material (e.g. an account password file).

        Concrete transports with a safe path (SFTP, local file I/O, WinRM WinRS env chunks)
        override this. The base fails closed rather than delegating to the visible
        command-line chunk loop, so a new transport cannot accidentally leak secrets.
        """
        raise TransportError(
            "this transport does not implement a secret-safe upload_sensitive() path")

    def upload(self, data: bytes, remote_path: str, timeout: int = 300, progress=None) -> None:
        """Default non-sensitive upload: stream base64 chunks through PowerShell.

        Never use this for secrets — chunks appear in remote command lines. Secret material
        must go through :meth:`upload_sensitive`, whose base implementation fails closed.
        ``progress`` (optional ``callable(done_bytes, total_bytes)``) is called as chunks are
        written, so a caller can surface upload percentage on the slow chunked path."""
        # gzip first: the fallback's cost is round-trips, and its usual payload (a staged .ps1)
        # compresses ~3-5x, so this cuts chunk count proportionally. The box decompresses on
        # finalize. mtime=0 makes the compressed bytes deterministic so the resume digest
        # matches across calls (gzip's default header timestamp changes every second).
        payload = gzip.compress(data, mtime=0)
        digest = hashlib.sha256(payload).hexdigest()
        b64 = base64.b64encode(payload).decode("ascii")
        tmp = remote_path + ".gz.b64"
        state = remote_path + ".gz.state"
        total = len(data)
        n_b64 = len(b64)

        # Resume support. The state file binds the temp to THIS payload (digest of the
        # compressed bytes); the temp's length is how many base64 chars already landed.
        # AppendAllText is atomic per chunk, so that length is a chunk boundary — a partial
        # tail is truncated defensively. A different payload resets the temp.
        prep = _prepare_upload_script(remote_path, tmp, state, digest)
        r = self.run_ps(prep, timeout=timeout)
        r.raise_for_status("prepare upload")
        try:
            off = int((r.stdout or "0").strip().splitlines()[-1] or 0)
        except (ValueError, IndexError):
            off = 0
        off -= off % _CHUNK
        if off < 0 or off > n_b64:
            off = 0
        if not off:
            self._run_ps_inline(
                f"[IO.File]::Create({ps.ps_string(tmp)}).Dispose()",
                timeout=timeout, idempotent=False,
            ).raise_for_status("reset upload")
        else:
            self._run_ps_inline(
                "$ErrorActionPreference='Stop';"
                f"$f=[IO.File]::Open({ps.ps_string(tmp)},'Open','Write');"
                f"$f.SetLength({off});$f.Close()",
                timeout=timeout, idempotent=False,
            ).raise_for_status("truncate partial chunk")
        for i in range(off, n_b64, _CHUNK):
            chunk = b64[i:i + _CHUNK]
            # [IO.File]::AppendAllText opens→appends→closes the file atomically per call — no
            # lingering stream handle (Add-Content could fail "Stream was not readable" when a
            # prior handle wasn't released). ASCII: the payload is pure base64.
            # _run_ps_inline (not run_ps): a chunk write must never trip the staging threshold
            # — that would upload via this same loop and recurse. idempotent=False: a blind
            # reconnect-retry would append the chunk twice and corrupt the file.
            self._run_ps_inline(
                "$ErrorActionPreference='Stop';"
                f"[IO.File]::AppendAllText({ps.ps_string(tmp)},{ps.ps_string(chunk)},[Text.Encoding]::ASCII)",
                timeout=timeout, idempotent=False,
            ).raise_for_status("write chunk")
            if progress is not None:
                # scale base64 offset back to original-byte progress (gzip/b64 ratio is fixed)
                done = min(total, int((i + len(chunk)) / n_b64 * total))
                try:
                    progress(done, total)
                except Exception:  # noqa: BLE001 — progress must never break the upload
                    pass
        # decode base64 → gunzip → verify original SHA-256 → atomic replace, all on the box.
        self.run_ps(
            _finalize_upload_script(remote_path, tmp, state,
                                    hashlib.sha256(data).hexdigest()),
            timeout=timeout,
        ).raise_for_status("finalize upload")

    def upload_chunked(self, data: bytes, remote_path: str, timeout: int = 300, progress=None) -> None:
        """Force the chunked fallback upload (ignoring any fast file channel)."""
        Transport.upload(self, data, remote_path, timeout=timeout, progress=progress)

    def discard_upload_state(self, remote_path: str, timeout: int = 60) -> None:
        """Remove any leftover chunked-upload temp/state files for ``remote_path``."""
        try:
            tmp = remote_path + ".gz.b64"
            state = remote_path + ".gz.state"
            part = remote_path + ".upload.tmp"
            self.run_ps(
                "$ErrorActionPreference='SilentlyContinue';"
                f"Remove-Item -LiteralPath {ps.ps_string(tmp)},"
                f"{ps.ps_string(state)},{ps.ps_string(part)} -Force -ErrorAction SilentlyContinue",
                timeout=timeout,
            )
        except Exception:  # noqa: BLE001 — best-effort cleanup
            pass

    # ---- resilient download primitives ------------------------------------
    def remote_stat(self, remote_path: str, timeout: int = 120) -> dict:
        """Return ``{"size": int, "mtime": int}`` for a remote file (PowerShell default).

        ``mtime`` is an opaque, monotonically comparable file timestamp (UTC ticks on
        Windows, nanoseconds on local/POSIX); it is only compared for equality to detect a
        changed remote file between resumed download attempts.
        """
        script = (
            "$ErrorActionPreference='Stop';"
            f"$i=Get-Item -LiteralPath {ps.ps_string(remote_path)} -ErrorAction Stop;"
            "@{size=[int64]$i.Length;mtime=[int64]$i.LastWriteTimeUtc.Ticks}|ConvertTo-Json -Compress"
        )
        r = self.run_ps(script, timeout=timeout, idempotent=True)
        r.raise_for_status("stat remote file")
        line = ((r.stdout or "").strip().splitlines() or [""])[-1].strip()
        try:
            data = json.loads(line)
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"stat remote file: unparseable output: {line[:200]}") from e
        return {"size": int(data.get("size", 0) or 0),
                "mtime": int(data.get("mtime", 0) or 0)}

    def read_remote_chunk(self, remote_path: str, offset: int, length: int,
                          timeout: int = 120) -> bytes:
        """Read up to ``length`` bytes at ``offset`` from a remote file (PowerShell default)."""
        script = (
            "$ErrorActionPreference='Stop';"
            f"$p={ps.ps_string(remote_path)};$off={int(offset)};$n={int(length)};"
            "$fs=[IO.File]::Open($p,'Open','Read','ReadWrite');"
            "try{$fs.Seek($off,'Begin')|Out-Null;"
            "$buf=New-Object byte[] $n;$read=0;"
            "while($read -lt $n){$r=$fs.Read($buf,$read,$n-$read);"
            "if($r -le 0){break};$read+=$r};"
            "Write-Output ('WINRDP_B64:'+[Convert]::ToBase64String($buf,0,$read))"
            "}finally{$fs.Dispose()}"
        )
        r = self.run_ps(script, timeout=timeout, idempotent=True)
        r.raise_for_status("read remote file")
        payload = ""
        for line in (r.stdout or "").splitlines():
            if line.startswith("WINRDP_B64:"):
                payload = line[len("WINRDP_B64:"):].strip()
                break
        else:
            # Some wrappers may strip/indent the marker; fall back to the last clean line.
            lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
            payload = lines[-1] if lines else ""
        try:
            return base64.b64decode(payload) if payload else b""
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"read remote file: invalid base64 chunk: {e}") from e

    def _try_fast_download(self, remote_path: str, timeout: int) -> Optional[bytes]:
        """Override to fetch a whole file through a one-shot fast channel; None = no fast."""
        return None

    @staticmethod
    def _download_chunk_size() -> int:
        try:
            n = int(config.env_int("WINRDP_DOWNLOAD_CHUNK", 32768))
        except Exception:  # noqa: BLE001
            n = 32768
        return max(1024, min(n, 262144))

    @staticmethod
    def _part_identity_matches(part: str, identity: tuple) -> bool:
        try:
            st = os.lstat(part)
        except OSError:
            return False
        return (stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)
                and (st.st_dev, st.st_ino) == identity)

    @classmethod
    def _remove_local_partial(cls, part: str, meta: str,
                              identity: Optional[tuple] = None) -> None:
        if part and (identity is None or cls._part_identity_matches(part, identity)):
            try:
                os.unlink(part)  # unlink never follows a symlink
            except OSError:
                pass
        try:
            os.unlink(meta)
        except OSError:
            pass

    @staticmethod
    def _read_part_meta(meta: str) -> Optional[dict]:
        """Read the partial identity file without following symlinks."""
        try:
            lst = os.lstat(meta)
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                return None
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(meta, flags)
            try:
                with os.fdopen(fd, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                raise
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    @staticmethod
    def _write_part_meta(parent: str, meta: str, identity: dict) -> None:
        """Best-effort atomically write identity via a private 0600 mkstemp file."""
        fd_tmp = None
        tmp = None
        try:
            fd_tmp, tmp = tempfile.mkstemp(prefix=".winrdp_part_", suffix=".json.tmp",
                                           dir=parent)
            try:
                os.fchmod(fd_tmp, 0o600)
            except (AttributeError, OSError):
                pass
            f = os.fdopen(fd_tmp, "w", encoding="utf-8")
            fd_tmp = None
            with f:
                json.dump(identity, f, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, meta)  # replaces a planted symlink itself, never its target
            tmp = None
        except OSError:
            pass
        finally:
            if fd_tmp is not None:
                try:
                    os.close(fd_tmp)
                except OSError:
                    pass
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    @staticmethod
    def _create_secure_part(part: str) -> tuple[int, tuple]:
        """Create a fresh partial file exclusively (0600, O_NOFOLLOW), or fail closed."""
        try:
            lst = os.lstat(part)
        except FileNotFoundError:
            lst = None
        if lst is not None:
            if stat.S_ISDIR(lst.st_mode):
                raise TransportError(f"partial path is a directory: {part}")
            try:
                os.unlink(part)  # removes a symlink itself, never follows it
            except OSError as e:
                raise TransportError(f"cannot replace stale partial file: {e}") from e
        flags = (os.O_RDWR | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0))
        try:
            fd = os.open(part, flags, 0o600)
        except OSError as e:
            raise TransportError(f"cannot create partial file securely: {e}") from e
        try:
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TransportError(f"partial file is not a regular file: {part}")
            return fd, (st.st_dev, st.st_ino)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    @staticmethod
    def _open_existing_part(part: str) -> Optional[tuple[int, int, str, tuple]]:
        """Securely open an existing regular partial for resume; None = restart from zero.

        Refuses symlinks/non-regular files, opens with O_NOFOLLOW, and checks the opened
        descriptor matches the lstat identity (TOCTOU) before trusting it.
        """
        try:
            lst = os.lstat(part)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            raise TransportError(f"refusing non-regular partial file: {part}")
        flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(part, flags, 0o600)
        except FileNotFoundError:
            return None
        except OSError as e:
            raise TransportError(f"cannot open partial file securely: {e}") from e
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode)
                    or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino)
                    or st.st_size != lst.st_size):
                os.close(fd)
                return None
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
            return fd, int(st.st_size), (st.st_dev, st.st_ino)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    @staticmethod
    def _hash_part(part: str, identity: tuple) -> str:
        """SHA-256 of the partial via a verified O_NOFOLLOW descriptor (no path race)."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(part, flags)
        except OSError as e:
            raise TransportError(f"cannot reopen partial file securely: {e}") from e
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode)
                    or (st.st_dev, st.st_ino) != identity):
                raise TransportError("partial file changed during download")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                h.update(block)
        return h.hexdigest()

    def download_to_file(self, remote_path: str, local_path: str, *, timeout: int = 300,
                         expected_sha256: str = "", resume: bool = True, progress=None,
                         cleanup_partial: bool = False, max_bytes: int = 0) -> dict:
        """Download a remote file with resumable chunks, SHA-256 verification and atomic
        replacement of ``local_path``.

        Partial bytes live in ``local_path.part`` with a small ``.part.json`` identity file
        (remote path/size/mtime). An interrupted transfer keeps the partial file for a later
        resume unless ``cleanup_partial=True``. If the remote file changed between attempts
        (or a resumed partial fails the expected hash), the partial is discarded and the
        download restarts once from byte 0. ``expected_sha256`` (hex) is verified before the
        final rename; on mismatch the destination is left untouched and partial files are
        removed. Raises :class:`DownloadVerificationError` on digest mismatch and
        :class:`TransportError` on other transfer failures.
        """
        parent = os.path.dirname(os.path.abspath(local_path)) or "."
        os.makedirs(parent, exist_ok=True)
        part = local_path + ".part"
        meta = local_path + ".part.json"
        want = (expected_sha256 or "").strip().lower()
        chunk_size = self._download_chunk_size()
        attempts = 0
        max_attempts = 2

        while True:
            attempts += 1
            stat = self.remote_stat(remote_path, timeout=min(timeout, 120))
            total = int(stat.get("size", 0))
            if max_bytes and total > max_bytes:
                raise TransportError(
                    f"remote file is {total} bytes, above the {max_bytes} byte limit")
            identity = {
                "remote_path": remote_path,
                "size": total,
                "mtime": stat.get("mtime", 0),
            }

            # Fast one-shot channel (SMB/SFTP) when no partial path exists at all (not even
            # a planted symlink). It is still verified/atomically placed; failures drop the
            # channel and fall through to the chunked resumable path below.
            if attempts == 1 and not os.path.lexists(part):
                try:
                    fast = self._try_fast_download(remote_path, timeout)
                except Exception as e:  # noqa: BLE001
                    _log.debug("fast download failed (%s); resumable chunk fallback", e)
                    fast = None
                if fast is not None:
                    if max_bytes and len(fast) > max_bytes:
                        raise TransportError(
                            f"remote file is {len(fast)} bytes, above the {max_bytes} byte limit")
                    part_id: Optional[tuple] = None
                    try:
                        fd, part_id = self._create_secure_part(part)
                        try:
                            f = os.fdopen(fd, "wb")
                        except Exception:
                            os.close(fd)
                            raise
                        with f:
                            f.write(fast)
                            f.flush()
                            os.fsync(f.fileno())
                        got = hashlib.sha256(fast).hexdigest()
                        if want and got != want:
                            self._remove_local_partial(part, meta, part_id)
                            raise DownloadVerificationError(
                                f"download verification failed: SHA-256 {got} does not match "
                                f"expected {want}", sha256=got, expected=want, bytes=len(fast))
                        if not self._part_identity_matches(part, part_id):
                            raise TransportError("partial file changed during download")
                        os.replace(part, local_path)
                        try:
                            os.unlink(meta)
                        except OSError:
                            pass
                        if progress is not None:
                            try:
                                progress(len(fast), len(fast))
                            except Exception:  # noqa: BLE001
                                pass
                        return {"ok": True, "bytes": len(fast), "sha256": got,
                                "verified": bool(want), "resumed": False, "resumed_from": 0,
                                "attempts": 1, "channel": self.file_channel() or "chunked"}
                    except DownloadVerificationError:
                        raise
                    except Exception as e:  # noqa: BLE001
                        if cleanup_partial:
                            self._remove_local_partial(part, meta, part_id)
                        if isinstance(e, TransportError):
                            raise
                        raise TransportError(f"write local download failed: {e}") from e

            part_fd: Optional[int] = None
            part_id = None
            start = 0
            mode = "r+b"
            if resume and os.path.lexists(part) and self._read_part_meta(meta) == identity:
                opened = self._open_existing_part(part)
                if opened is not None:
                    part_fd, size, part_id = opened
                    if size <= total:
                        start = size
                        mode = "ab"
                    else:
                        os.close(part_fd)
                        part_fd = None
            if part_fd is None:
                self._remove_local_partial(part, meta)
                part_fd, part_id = self._create_secure_part(part)
                self._write_part_meta(parent, meta, identity)
                start = 0
                mode = "r+b"
            resumed_from = start
            try:
                if progress is not None:
                    try:
                        progress(start, total)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    f = os.fdopen(part_fd, mode)
                except Exception:
                    os.close(part_fd)
                    part_fd = None
                    raise
                part_fd = None  # now owned by f
                with f:
                    f.truncate(start)
                    f.seek(start)
                    done = start
                    while done < total:
                        length = min(chunk_size, total - done)
                        chunk = self.read_remote_chunk(remote_path, done, length, timeout=timeout)
                        if not chunk:
                            raise TransportError(
                                f"short read from remote file at offset {done}/{total}")
                        if done + len(chunk) > total:
                            chunk = chunk[:total - done]
                        f.write(chunk)
                        done += len(chunk)
                        if progress is not None:
                            try:
                                progress(done, total)
                            except Exception:  # noqa: BLE001
                                pass
                    f.flush()
                    os.fsync(f.fileno())
                got = self._hash_part(part, part_id)
                if want and got != want:
                    self._remove_local_partial(part, meta, part_id)
                    if resumed_from > 0 and attempts < max_attempts:
                        continue  # stale/corrupt partial: restart once from zero
                    raise DownloadVerificationError(
                        f"download verification failed: SHA-256 {got} does not match expected "
                        f"{want}", sha256=got, expected=want, bytes=total)
                if not self._part_identity_matches(part, part_id):
                    raise TransportError("partial file changed during download")
                os.replace(part, local_path)
                try:
                    os.unlink(meta)
                except OSError:
                    pass
                return {"ok": True, "bytes": total, "sha256": got, "verified": bool(want),
                        "resumed": resumed_from > 0, "resumed_from": resumed_from,
                        "attempts": attempts, "channel": "chunked"}
            except DownloadVerificationError:
                if part_fd is not None:
                    os.close(part_fd)
                raise
            except Exception:
                if part_fd is not None:
                    os.close(part_fd)
                if cleanup_partial:
                    self._remove_local_partial(part, meta, part_id)
                raise

    def download(self, remote_path: str, timeout: int = 300) -> bytes:
        """Default download: base64-encode on the box, decode locally."""
        r = self.run_ps(
            f"[Convert]::ToBase64String([IO.File]::ReadAllBytes({ps.ps_string(remote_path)}))",
            timeout=timeout,
        ).raise_for_status("download")
        return base64.b64decode(r.stdout.strip())

    def file_channel(self) -> Optional[str]:
        """Name of the channel :meth:`upload` will actually use — ``smb``/``sftp``/``local``,
        or ``None`` for the chunked base64-over-run_ps fallback (~50x slower).

        Callers use this to size a transfer *before* starting it: see
        :func:`transfer_eta_seconds`. Cheap after the first call (the probe is cached)."""
        return None

    def probe(self) -> bool:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:
        pass


# ---------------------------------------------------------------------------
# WinRM
# ---------------------------------------------------------------------------
class WinRMTransport(Transport):
    name = "winrm"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        use_ssl: bool = False,
        port: Optional[int] = None,
        auth: str = "ntlm",
        domain: str = "",
        cert_validation: str = "ignore",
        ssh_host_key_policy: str = "auto",
        console_encoding: str = "",
        proxy: Optional[str] = "legacy_requests",
    ) -> None:
        self.host = host
        self._console_encoding = console_encoding
        self._remote_encoding: Optional[str] = None  # lazily detected OEM codec ("" = none)
        self._use_ssl = use_ssl
        self.port = port or (5986 if use_ssl else 5985)
        proto = "https" if use_ssl else "http"
        self._endpoint = f"{proto}://{host}:{self.port}/wsman"
        self._user = f"{domain}\\{username}" if domain else username
        self._password = password
        self._auth = auth
        # pywinrm's proxy argument: "legacy_requests" (default/env), a URL, or None
        # (direct/no proxy). Resolved by winrdp_mcp.proxy from the host's proxy field.
        self._proxy = proxy
        self._cert_validation = cert_validation
        self._ssh_host_key_policy = ssh_host_key_policy
        self._fchan = None  # lazy fast file channel: None=untried, False=none, else (kind,obj)
        # pywinrm's Session (requests.Session + the open WSMan shell) is NOT thread-safe:
        # two concurrent calls on one host would interleave and wedge the shell (HTTP 400
        # cascade). Serialize all use of this session; different hosts hold different locks,
        # so cross-host fan-out still runs in parallel. Reentrant: upload() calls run_ps().
        self._oplock = threading.RLock()
        self._connect()
        if use_ssl and cert_validation == "ignore":
            _log.warning("winrm %s: HTTPS with cert validation DISABLED (MITM-exploitable); "
                         "set the host's winrm_cert_validation='validate' in production", host)

    def _connect(self) -> None:
        import winrm  # imported lazily so core import stays cheap

        self._session = winrm.Session(
            self._endpoint,
            auth=(self._user, self._password),
            transport=self._auth,
            server_cert_validation=self._cert_validation,
            operation_timeout_sec=WINRM_OP_TIMEOUT,
            read_timeout_sec=WINRM_READ_TIMEOUT,
            proxy=self._proxy,
        )
        _log.debug("winrm session -> %s (%s auth, proxy=%s)",
                   self._endpoint, self._auth, proxy_mod.redact_proxy_url(self._proxy))

    @staticmethod
    def _is_recoverable(exc: Exception) -> bool:
        """A dropped/wedged connection (transient) vs. a real remote error.

        A remote OperationTimeout / overload closes the socket (RemoteDisconnected) or
        leaves the WSMan shell in a state that answers every later request with HTTP 400.
        Both are cured by tearing down the pywinrm Session and reconnecting.
        """
        import requests

        if isinstance(exc, (requests.exceptions.ConnectionError,
                            requests.exceptions.ChunkedEncodingError,
                            requests.exceptions.Timeout)):
            return True
        # pywinrm WinRMTransportError carries the HTTP code; 400/500 on a previously-good
        # session means the shell/connection is wedged.
        code = getattr(exc, "code", None)
        if code in (400, 500):
            return True
        msg = str(exc)
        return any(token in msg.lower() for token in ("code 400", "code 500", "remotedisconnected", "connection closed"))

    def _run(self, fn, *, idempotent: bool = False):
        """Run a pywinrm call, reconnecting + retrying once on a recoverable error.

        The retry is only safe for idempotent calls (reads/probes): a remote OperationTimeout
        can close the socket AFTER the command already executed, so a blind retry of a
        mutating call (create user, append a file chunk) would double-apply it. Mutating
        callers pass idempotent=False — a recoverable error still reconnects the session for
        the NEXT call, but the failing operation propagates instead of silently re-running.
        """
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            if not self._is_recoverable(e):
                raise
            if not idempotent:
                _log.warning("winrm %s: recoverable error (%s) on a non-idempotent call; "
                             "reconnecting for next call, not retrying", self.host, type(e).__name__)
                try:
                    self._connect()
                except Exception:  # noqa: BLE001
                    pass
                raise
            _log.warning("winrm %s: recoverable error (%s); reconnecting + retrying once",
                         self.host, type(e).__name__)
            self._connect()
            return fn()  # a second failure propagates

    def _fallback_encoding(self) -> str:
        """Detect the remote Windows OEM code page once, lazily, only if non-UTF-8 output
        actually needs decoding — avoids an extra WSMan round-trip on every normal call."""
        if self._remote_encoding is not None:
            return self._remote_encoding
        enc = ""
        try:
            with self._oplock:
                self._apply_timeout(15)
                r = self._run(
                    lambda: self._session.run_ps(
                        "[Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage"),
                    idempotent=True,
                )
            for tok in r.std_out.decode("ascii", "ignore").split():
                if tok.isdigit():
                    enc = ps.encoding_for_codepage(int(tok))
                    if enc == "utf-8":
                        enc = ""
                    break
        except Exception:  # noqa: BLE001
            enc = ""
        self._remote_encoding = enc
        return enc

    def _apply_timeout(self, timeout: int) -> None:
        """Best-effort: bound this call by the caller's timeout instead of only the
        construction-time default, so a wedged connection can't block for the full
        read-timeout regardless of a short per-call budget (e.g. a waiter poll)."""
        try:
            op = max(20, min(int(timeout), WINRM_OP_TIMEOUT))
            self._session.protocol.operation_timeout_sec = op
            self._session.protocol.transport.read_timeout_sec = op + 30
        except Exception:  # noqa: BLE001
            pass

    def _receive_command(self, command, args, timeout, *, powershell=False):
        """Read WinRS frames with a deadline instead of pywinrm's unbounded receive loop."""
        from contextlib import suppress

        from winrm import Response
        from winrm.exceptions import WinRMOperationTimeoutError

        from .progress import phase

        protocol = self._session.protocol
        deadline = time.monotonic() + timeout
        out, err = bytearray(), bytearray()
        phase("opening WinRM shell")
        shell = protocol.open_shell()
        cmd = None
        try:
            phase("submitting WinRM command")
            cmd = protocol.run_command(shell, command, args)
            phase("WinRM accepted command, waiting for output")
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TransportError(
                        f"WinRM timeout after {timeout}s, received {len(out) + len(err)} bytes. "
                        "Remote work may still be running. Use detach=True and task_status "
                        "for long PowerShell jobs.")
                protocol.operation_timeout_sec = max(1, min(15, int(left)))
                protocol.transport.read_timeout_sec = min(left + 2, protocol.operation_timeout_sec + 10)
                try:
                    stdout, stderr, rc, done = protocol.get_command_output_raw(shell, cmd)
                except WinRMOperationTimeoutError:
                    phase(f"WinRM replied, waiting for output ({len(out) + len(err)} bytes received)")
                    continue
                out.extend(stdout)
                err.extend(stderr)
                phase(f"WinRM received {len(out)} stdout bytes, {len(err)} stderr bytes")
                if done:
                    result = Response((bytes(out), bytes(err), rc))
                    if powershell and err:
                        result.std_err = self._session._clean_error_msg(result.std_err)
                    return result
        finally:
            protocol.operation_timeout_sec = 3
            protocol.transport.read_timeout_sec = 5
            if cmd is not None:
                with suppress(Exception):
                    protocol.cleanup_command(shell, cmd)
            with suppress(Exception):
                protocol.close_shell(shell)
            self._apply_timeout(timeout)

    def _command(self, command, args, timeout, *, powershell=False):
        self._apply_timeout(timeout)
        if hasattr(getattr(self._session, "protocol", None), "get_command_output_raw"):
            if powershell:
                command = "powershell -encodedcommand " + ps.encode_command(command)
            return self._receive_command(command, args, timeout, powershell=powershell)
        if powershell:
            return self._session.run_ps(command)
        return self._session.run_cmd(command, args)

    def run_ps(self, script: str, timeout: int = 120,
               idempotent: bool = False) -> ExecResult:
        # NOTE: no thread-based watchdog here. pywinrm's Session (requests.Session + the open
        # WSMan shell) is not thread-safe; abandoning a call mid-flight corrupts it and every
        # later request returns HTTP 400. Bounding comes from read_timeout_sec; a dropped or
        # wedged connection is healed by _run reconnecting and retrying once. All session use
        # is serialized by _oplock (reentrant, so the staging path below re-enters safely).
        #
        # idempotent defaults to False: a retry after a mid-flight drop can run a MUTATING
        # script twice (two hung powershell.exe were exactly this). Reads opt in explicitly.
        if len(script) > _MAX_INLINE_PS:
            # pywinrm packs run_ps as `powershell -EncodedCommand <base64>` on ONE command
            # line; a big script overflows the length limit. Stage it and run via -File.
            return self._run_ps_via_file(script, timeout)
        _log.debug("winrm run_ps %s: %s", self.host, script[:120].replace("\n", " "))
        with self._oplock:
            r = self._run(lambda: self._command(script, [], timeout, powershell=True),
                          idempotent=idempotent)
        return ExecResult(
            stdout=self._decode_output(r.std_out),
            stderr=self._decode_output(r.std_err),
            rc=r.status_code,
        )

    def _run_ps_inline(self, script: str, timeout: int = 120,
                       idempotent: bool = False) -> ExecResult:
        # Same as run_ps but NEVER stages to a file: used by the base upload chunk loop so an
        # upload can't re-enter staging (which uploads → recurses). Chunks are < _MAX_INLINE_PS.
        with self._oplock:
            self._apply_timeout(timeout)
            r = self._run(lambda: self._session.run_ps(script), idempotent=idempotent)
        return ExecResult(
            stdout=self._decode_output(r.std_out),
            stderr=self._decode_output(r.std_err),
            rc=r.status_code,
        )

    def _run_ps_via_file(self, script: str, timeout: int) -> ExecResult:
        rid = binascii.hexlify(os.urandom(6)).decode()
        remote = f"{REMOTE_TMP}\\winrdp_ps_{rid}.ps1"
        # Hold the session lock across upload + exec + cleanup so another thread can't
        # interleave on this shell mid-stage. Reentrant: upload() re-acquires it.
        with self._oplock:
            # UTF-8 BOM so `-File` decodes correctly on 5.1 and 7; upload chunks stay small.
            self.upload(script.encode("utf-8-sig"), remote)
            try:
                self._apply_timeout(timeout)
                # Executing a staged script is not idempotent — don't blind-retry it.
                r = self._run(lambda: self._command(
                    "powershell", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", remote],
                    timeout),
                    idempotent=False)
                return ExecResult(
                    stdout=self._decode_output(r.std_out),
                    stderr=self._decode_output(r.std_err),
                    rc=r.status_code,
                )
            finally:
                try:
                    self._run(lambda: self._session.run_ps(
                        f"Remove-Item -LiteralPath {ps.ps_string(remote)} -Force -ErrorAction SilentlyContinue"),
                        idempotent=False)
                except Exception:
                    pass

    def run_cmd(self, command: str, timeout: int = 120, idempotent: bool = False) -> ExecResult:
        # A cmd.exe command line is assumed mutating (shutdown, netsh, schtasks, sc): don't
        # blind-retry it on a mid-flight drop. Callers with a read-only command can opt in.
        with self._oplock:
            r = self._run(lambda: self._command("cmd.exe", ["/c", command], timeout),
                          idempotent=idempotent)
        return ExecResult(
            stdout=self._decode_output(r.std_out),
            stderr=self._decode_output(r.std_err),
            rc=r.status_code,
        )

    def _fast_channel(self):
        """Pick (once, cached) the fastest file channel to the box: SMB admin share, else
        SFTP over SSH, else None (caller falls back to chunked base64 over run_ps).

        Chunked run_ps is many round-trips; SMB/SFTP move a file in one shot. SMB needs no
        install (445 + ADMIN$); SFTP needs OpenSSH (which provisioning can enable)."""
        if self._fchan is not None:
            return self._fchan or None
        from .config import SMB_PORT, SSH_PORT
        dom = self._user.split("\\")[0] if "\\" in self._user else ""
        usr = self._user.split("\\")[-1]
        # 1) SMB admin share — no install required
        try:
            if port_open(self.host, SMB_PORT, timeout=2):
                smb = SMBFiles(self.host, usr, self._password, dom)
                if smb.probe():
                    self._fchan = ("smb", smb)
                    _log.debug("winrm %s: fast file channel = SMB", self.host)
                    return self._fchan
        except Exception as e:  # noqa: BLE001
            _log.debug("winrm %s: SMB channel unavailable: %s", self.host, e)
        # 2) SFTP over SSH — verify the subsystem by moving a byte, not just by connecting.
        # Auth can succeed while sshd_config denies the sftp-server subsystem (or the account
        # is chrooted without one); claiming "sftp (verified)" then would be a false positive.
        try:
            if port_open(self.host, SSH_PORT, timeout=2):
                ssh = SSHTransport(self.host, usr, self._password, port=SSH_PORT,
                                   host_key_policy=getattr(self, "_ssh_host_key_policy", "auto"))
                try:
                    if ssh.verify_sftp():
                        self._fchan = ("sftp", ssh)
                        _log.debug("winrm %s: fast file channel = SFTP (verified)", self.host)
                        return self._fchan
                except Exception as e:  # noqa: BLE001
                    _log.debug("winrm %s: SFTP subsystem unavailable: %s", self.host, e)
                try:
                    ssh.close()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            _log.debug("winrm %s: SFTP channel unavailable: %s", self.host, e)
        self._fchan = False
        return None

    def file_channel(self) -> Optional[str]:
        with self._oplock:
            ch = self._fast_channel()
        return ch[0] if ch else None

    def _drop_fast_channel(self) -> None:
        """Close and forget the current fast file channel (so it isn't leaked when it fails
        and we fall back to chunked base64)."""
        ch = self._fchan
        self._fchan = False
        if isinstance(ch, tuple):
            try:
                ch[1].close()
            except Exception:  # noqa: BLE001
                pass

    def upload(self, data: bytes, remote_path: str, timeout: int = 300, progress=None) -> None:
        with self._oplock:
            ch = self._fast_channel()
            if ch:
                kind, obj = ch
                try:
                    obj.write(data, remote_path) if kind == "smb" else obj.upload(data, remote_path, timeout)
                    if progress is not None:
                        try:  # fast channel moves the file in one shot — report completion
                            progress(len(data), len(data))
                        except Exception:  # noqa: BLE001
                            pass
                    return
                except Exception as e:  # noqa: BLE001
                    _log.debug("winrm %s: fast upload failed (%s); chunked fallback", self.host, e)
                    self._drop_fast_channel()
            self.upload_chunked(data, remote_path, timeout=timeout, progress=progress)

    def upload_chunked(self, data: bytes, remote_path: str, timeout: int = 300,
                       progress=None) -> None:
        """Use a single WinRS process for the entire transfer on current pywinrm."""
        with self._oplock:
            protocol = self._session.protocol
            stream = all(hasattr(protocol, name) for name in
                         ("send_command_input", "get_command_output_raw"))
            deadline = time.monotonic() + timeout
            try:
                self._upload_chunked_env(data, remote_path, timeout, progress, stream=stream)
            except Exception as exc:
                left = int(deadline - time.monotonic())
                if not stream or left <= 0 or not self._is_recoverable(exc):
                    raise
                # Re-read the on-disk offset after reconnect, including unacknowledged writes.
                self._upload_chunked_env(data, remote_path, left, progress, stream=True)

    def _send_upload(self, tmp, b64, offset, total, remaining, progress, finalize):
        from winrm.exceptions import WinRMOperationTimeoutError

        def send():
            protocol = self._session.protocol

            def budget():
                seconds = min(45, remaining())
                protocol.operation_timeout_sec = max(1, seconds - 5)
                protocol.transport.read_timeout_sec = seconds

            budget()
            shell = protocol.open_shell(env_vars={"WINRDP_UPLOAD_PATH": tmp})
            cmd = None
            try:
                script = (
                    "$ErrorActionPreference='Stop';"
                    "$f=[IO.File]::Open($env:WINRDP_UPLOAD_PATH,'OpenOrCreate','Write');"
                    f"try{{$f.SetLength({offset});$f.Position={offset};"
                    "[Console]::OpenStandardInput().CopyTo($f,65536)"
                    "}finally{$f.Dispose()};"
                    f"if([IO.FileInfo]::new($env:WINRDP_UPLOAD_PATH).Length -ne {len(b64)})"
                    "{throw 'Incomplete WinRS input'};"
                )
                if len(script) + len(finalize) <= _MAX_INLINE_PS:
                    script += finalize
                    combined = True
                else:
                    combined = False
                budget()
                cmd = protocol.run_command(
                    shell, "powershell.exe -NoProfile -NonInteractive -EncodedCommand "
                    + ps.encode_command(script), console_mode_stdin=False)
                # WSMan applies its envelope limit after another layer of base64.
                size = 1024 * max(16, min(config.env_int("WINRDP_UPLOAD_STDIN_KB", 96), 256))
                for i in range(offset, len(b64), size):
                    budget()
                    chunk = b64[i:i + size].encode("ascii")
                    end = i + len(chunk)
                    protocol.send_command_input(shell, cmd, chunk, end=end == len(b64))
                    if progress:
                        try:
                            progress(total * end // len(b64), total)
                        except Exception:
                            pass
                errors = bytearray()
                while True:
                    budget()
                    try:
                        _, err, rc, done = protocol.get_command_output_raw(shell, cmd)
                    except WinRMOperationTimeoutError:
                        continue
                    errors.extend(err[:max(0, 2048 - len(errors))])
                    if done:
                        if rc:
                            raise TransportError("WinRS upload: " + errors.decode(errors="replace"))
                        return combined
            finally:
                protocol.operation_timeout_sec = 3
                protocol.transport.read_timeout_sec = 5
                try:
                    if cmd is not None:
                        protocol.cleanup_command(shell, cmd)
                finally:
                    protocol.close_shell(shell)

        try:
            return self._run(send, idempotent=False)
        finally:
            self._apply_timeout(WINRM_OP_TIMEOUT)

    def upload_sensitive(self, data: bytes, remote_path: str, timeout: int = 300,
                         progress=None) -> None:
        """Upload a secret without putting it on the remote command line.

        Fast channels (SMB/SFTP) are already safe. Without one, the normal base chunk loop
        would embed base64 pieces of the secret in ``powershell -EncodedCommand`` — visible
        in process command lines / Event 4688. Instead pass each chunk as a WinRS shell
        environment variable in the SOAP Create request and have a static script write it;
        only ``$env:WINRDP_UPLOAD_*`` carries the data, never ``powershell.exe -EncodedCommand``.
        """
        with self._oplock:
            ch = self._fast_channel()
            if ch:
                kind, obj = ch
                try:
                    obj.write(data, remote_path) if kind == "smb" else obj.upload(data, remote_path, timeout)
                    if progress is not None:
                        try:
                            progress(len(data), len(data))
                        except Exception:  # noqa: BLE001
                            pass
                    return
                except Exception as e:  # noqa: BLE001
                    _log.debug("winrm %s: fast sensitive upload failed (%s); env fallback", self.host, e)
                    self._drop_fast_channel()
            self._upload_via_env(data, remote_path, timeout)
            if progress is not None:
                try:
                    progress(len(data), len(data))
                except Exception:  # noqa: BLE001
                    pass

    def _run_ps_with_env(self, script: str, env: dict, timeout: int = 120) -> ExecResult:
        """Run a short PowerShell script with ``env`` set on the WinRS shell (not its argv)."""
        enc = ps.encode_command("$ErrorActionPreference='Stop';" + script)
        cmd = f"powershell -NoProfile -NonInteractive -EncodedCommand {enc}"

        def go():
            protocol = self._session.protocol
            shell_id = protocol.open_shell(env_vars=dict(env))
            cmd_id = None
            try:
                cmd_id = protocol.run_command(shell_id, cmd)
                return protocol.get_command_output(shell_id, cmd_id)
            finally:
                if cmd_id is not None:
                    try:
                        protocol.cleanup_command(shell_id, cmd_id)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    protocol.close_shell(shell_id)
                except Exception:  # noqa: BLE001
                    pass

        with self._oplock:
            self._apply_timeout(timeout)
            out, err, rc = self._run(go, idempotent=False)
        return ExecResult(self._decode_output(out), self._decode_output(err), rc)

    def _upload_chunked_env(self, data: bytes, remote_path: str, timeout: int = 300,
                            progress=None, *, stream=False) -> None:
        """Stream gzip + base64 over WinRS stdin, with env chunks for older clients.

        Same on-box temp/state layout as the base :meth:`Transport.upload` (so resume works
        across both paths), but each round-trip carries up to ~9 KB of compressed bytes by
        default (``WINRDP_UPLOAD_ENV_CHUNK`` base64 chars, clamped to the 32 KiB env block)
        instead of 1.6 KB on the PowerShell command line.
        """
        deadline = time.monotonic() + timeout

        def remaining():
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("WinRM upload timed out")
            return max(1, int(left))

        payload = gzip.compress(data, mtime=0)
        digest = hashlib.sha256(payload).hexdigest()
        b64 = base64.b64encode(payload).decode("ascii")
        chunk_size = max(1024, min(int(config.env_int("WINRDP_UPLOAD_ENV_CHUNK", 12000)), 28000))
        tmp = remote_path + ".gz.b64"
        state = remote_path + ".gz.state"
        total = len(data)
        n_b64 = len(b64)
        prep = _prepare_upload_script(remote_path, tmp, state, digest)
        r = self.run_ps(prep, timeout=remaining())
        r.raise_for_status("prepare upload")
        try:
            off = int((r.stdout or "0").strip().splitlines()[-1] or 0)
        except (ValueError, IndexError):
            off = 0
        if off < 0 or off > n_b64:
            off = 0
        if stream and off < n_b64:
            finalize = _finalize_upload_script(remote_path, tmp, state, hashlib.sha256(data).hexdigest())
            if self._send_upload(tmp, b64, off, total, remaining, progress, finalize):
                return
            off = n_b64
        elif off != n_b64:
            off -= off % chunk_size
        if off and off != n_b64:
            self.run_ps(
                "$ErrorActionPreference='Stop';"
                f"$f=[IO.File]::Open({ps.ps_string(tmp)},'Open','Write');"
                f"$f.SetLength({off});$f.Close()",
                timeout=remaining(), idempotent=False,
            ).raise_for_status("truncate partial chunk")
        for i in range(off, n_b64, chunk_size):
            chunk = b64[i:i + chunk_size]
            # Write the base64 TEXT into the shared .gz.b64 temp (same layout as the base
            # loop, which finalize decodes + gunzips). Writing decoded bytes here corrupted
            # the base64 step and yielded a 0-byte remote file.
            if i == 0:
                script = (
                    "[IO.File]::WriteAllText($env:WINRDP_UPLOAD_PATH,"
                    "$env:WINRDP_UPLOAD_B64,[Text.Encoding]::ASCII)"
                )
            else:
                script = (
                    "[IO.File]::AppendAllText($env:WINRDP_UPLOAD_PATH,"
                    "$env:WINRDP_UPLOAD_B64,[Text.Encoding]::ASCII)"
                )
            rr = self._run_ps_with_env(
                script,
                {"WINRDP_UPLOAD_PATH": tmp, "WINRDP_UPLOAD_B64": chunk},
                timeout=remaining(),
            )
            rr.raise_for_status("write env chunk")
            if progress is not None:
                done = min(total, int((i + len(chunk)) / n_b64 * total))
                try:
                    progress(done, total)
                except Exception:  # noqa: BLE001 — progress must never break the upload
                    pass
        self.run_ps(
            _finalize_upload_script(remote_path, tmp, state,
                                    hashlib.sha256(data).hexdigest()),
            timeout=remaining(),
        ).raise_for_status("finalize upload")

    def _upload_via_env(self, data: bytes, remote_path: str, timeout: int = 300) -> None:
        # WinRS/WinRM env blocks are comfortably under the 32 KiB Windows limit at 12k chars.
        _ENV_CHUNK = 12000
        b64 = base64.b64encode(data).decode("ascii")
        chunks = [b64[i:i + _ENV_CHUNK] for i in range(0, len(b64), _ENV_CHUNK)] or [""]
        for i, chunk in enumerate(chunks):
            if i == 0:
                script = (
                    "$b=[Convert]::FromBase64String($env:WINRDP_UPLOAD_B64);"
                    "[IO.File]::WriteAllBytes($env:WINRDP_UPLOAD_PATH,$b)"
                )
            else:
                script = (
                    "$b=[Convert]::FromBase64String($env:WINRDP_UPLOAD_B64);"
                    "$f=[IO.File]::Open($env:WINRDP_UPLOAD_PATH,'Append','Write');"
                    "try{$f.Write($b,0,$b.Length)}finally{$f.Close()}"
                )
            if not b64:
                script = "[IO.File]::WriteAllBytes($env:WINRDP_UPLOAD_PATH,[byte[]]@())"
            r = self._run_ps_with_env(
                script,
                {"WINRDP_UPLOAD_PATH": remote_path, "WINRDP_UPLOAD_B64": chunk},
                timeout=timeout,
            )
            r.raise_for_status("write sensitive file")

    def download(self, remote_path: str, timeout: int = 300) -> bytes:
        with self._oplock:
            ch = self._fast_channel()
            if ch:
                kind, obj = ch
                try:
                    return obj.read(remote_path) if kind == "smb" else obj.download(remote_path, timeout)
                except Exception as e:  # noqa: BLE001
                    _log.debug("winrm %s: fast download failed (%s); base64 fallback", self.host, e)
                    self._drop_fast_channel()
            return super().download(remote_path, timeout=timeout)

    def _try_fast_download(self, remote_path: str, timeout: int) -> Optional[bytes]:
        with self._oplock:
            ch = self._fast_channel()
            if not ch:
                return None
            kind, obj = ch
            try:
                return obj.read(remote_path) if kind == "smb" else obj.download(remote_path, timeout)
            except Exception as e:  # noqa: BLE001
                _log.debug("winrm %s: fast download failed (%s); chunked fallback", self.host, e)
                self._drop_fast_channel()
                return None

    def close(self) -> None:
        # Close whichever fast channel we opened — SFTP (paramiko client + socket + thread)
        # OR SMB (a process-global smbclient session). Both were leaked before.
        if isinstance(self._fchan, tuple):
            try:
                self._fchan[1].close()
            except Exception:  # noqa: BLE001
                pass
            self._fchan = None

    def probe(self) -> bool:
        try:
            r = self.run_ps("$true", timeout=15, idempotent=True)
            return r.ok
        except Exception:
            return False


# ---------------------------------------------------------------------------
# SSH (Windows OpenSSH)
# ---------------------------------------------------------------------------
def _known_hosts_path() -> str:
    """Per-user writable known_hosts for winrdp-mcp (persists TOFU keys across runs)."""
    return str(config.data_dir() / "known_hosts")


def _load_known_hosts(client) -> None:
    """Load system/user known_hosts AND winrdp's persisted known_hosts into ``client``."""
    try:
        client.load_system_host_keys()
    except Exception as e:  # noqa: BLE001 — an unreadable system file must not block connect
        _log.debug("ssh: could not load system host keys: %s", e)
    kh = _known_hosts_path()
    try:
        if os.path.exists(kh):
            client.load_host_keys(kh)
    except Exception as e:  # noqa: BLE001
        _log.warning("ssh: could not load known_hosts %s: %s", kh, e)


def _persist_known_hosts(client) -> None:
    """Save keys accepted by AutoAddPolicy so the next connection verifies them."""
    kh = _known_hosts_path()
    try:
        os.makedirs(os.path.dirname(kh), exist_ok=True)
        client.get_host_keys().save(kh)
    except Exception as e:  # noqa: BLE001
        _log.warning("ssh: could not persist host key to %s: %s", kh, e)


def open_ssh_client(
    host: str,
    username: str,
    password: str = "",
    *,
    port: int = 22,
    key_filename: Optional[str] = None,
    host_key_policy: str = "auto",
    timeout: int = 15,
    look_for_keys: Optional[bool] = None,
    allow_agent: Optional[bool] = None,
):
    """Connect a paramiko SSHClient with persistent trust-on-first-use / strict policies.

    host_key_policy: "auto" = trust-on-first-use, persisted to winrdp's known_hosts after a
    successful connect; "reject" = only accept keys already present in known_hosts (system,
    user, or winrdp's file). New keys are NOT saved if authentication fails.
    """
    import paramiko

    client = paramiko.SSHClient()
    _load_known_hosts(client)
    policy = paramiko.RejectPolicy() if host_key_policy == "reject" else paramiko.AutoAddPolicy()
    client.set_missing_host_key_policy(policy)
    if look_for_keys is None:
        look_for_keys = bool(key_filename)
    if allow_agent is None:
        allow_agent = bool(key_filename)
    try:
        client.connect(
            hostname=host,
            port=port,
            username=username,
            password=password or None,
            key_filename=key_filename,
            look_for_keys=look_for_keys,
            allow_agent=allow_agent,
            timeout=timeout,
        )
    except Exception:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass
        raise
    if host_key_policy != "reject":
        _persist_known_hosts(client)
    return client


class SSHTransport(Transport):
    name = "ssh"

    def __init__(
        self,
        host: str,
        username: str,
        password: str = "",
        *,
        port: int = 22,
        key_filename: Optional[str] = None,
        host_key_policy: str = "auto",
        console_encoding: str = "",
    ) -> None:
        self.host = host
        self.port = port
        self._console_encoding = console_encoding
        self._oplock = threading.RLock()  # serialize channel/SFTP use (paramiko isn't safe under races)
        self._posix: Optional[bool] = None  # cached: does this host have a POSIX shell?
        self._client = open_ssh_client(
            host, username, password, port=port, key_filename=key_filename,
            host_key_policy=host_key_policy,
        )

    def is_posix(self) -> bool:
        """True when the SSH host runs a POSIX shell (Linux/macOS), not Windows OpenSSH."""
        if self._posix is None:
            try:
                r = self._exec("sh -c 'echo WINRDP_POSIX'", 15)
                self._posix = "WINRDP_POSIX" in r.stdout
            except Exception:  # noqa: BLE001
                self._posix = False
        return self._posix

    def run_sh(self, script: str, timeout: int = 120) -> ExecResult:
        """Run a POSIX shell command. Only meaningful when :meth:`is_posix` is true."""
        if not self.is_posix():
            raise TransportError("host has no POSIX shell (use run_ps for Windows SSH)")
        return self._exec(f"sh -lc {shlex.quote(script)}", timeout)

    def run_ps(self, script: str, timeout: int = 120,
               idempotent: bool = False) -> ExecResult:
        if len(script) > _MAX_INLINE_PS:
            return self._run_ps_via_file(script, timeout)
        enc = ps.encode_command(script)
        return self._exec(f"powershell -NoProfile -NonInteractive -EncodedCommand {enc}", timeout)

    def _run_ps_via_file(self, script: str, timeout: int) -> ExecResult:
        rid = binascii.hexlify(os.urandom(6)).decode()
        remote = f"{REMOTE_TMP}\\winrdp_ps_{rid}.ps1"
        self.upload(script.encode("utf-8-sig"), remote)  # SFTP — no length limit
        try:
            return self._exec(
                f'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{remote}"', timeout)
        finally:
            try:
                self._exec(f'powershell -NoProfile -Command "Remove-Item -LiteralPath '
                           f'\'{remote}\' -Force -ErrorAction SilentlyContinue"', 30)
            except Exception:
                pass

    def run_cmd(self, command: str, timeout: int = 120) -> ExecResult:
        if self.is_posix():
            return self.run_sh(command, timeout)
        # The SSH DefaultShell is set to PowerShell by provisioning, so a bare command
        # would run under PowerShell (wrong quoting/`$` interpolation for cmd builtins like
        # schtasks/shutdown/netsh). Force real cmd.exe semantics by invoking it explicitly.
        return self.run_ps(f"& $env:ComSpec /c {ps.ps_string(command)}", timeout)

    def _exec(self, command: str, timeout: int) -> ExecResult:
        with self._oplock:
            stdin, stdout, stderr = self._client.exec_command(command, timeout=timeout)
            out = self._decode_output(stdout.read())
            err = self._decode_output(stderr.read())
            rc = stdout.channel.recv_exit_status()
        return ExecResult(out, err, rc)

    def file_channel(self) -> Optional[str]:
        return "sftp"

    def verify_sftp(self) -> bool:
        """Prove the SFTP subsystem works: open it, write a byte, remove it.

        Written in the account's home directory so it needs no pre-created remote dir.
        Raises on any failure; the fast-channel probe treats that as "no SFTP".
        """
        rid = binascii.hexlify(os.urandom(6)).decode()
        name = f"winrdp_sftp_{rid}.tmp"
        with self._oplock:
            sftp = self._client.open_sftp()
            try:
                sftp.putfo(io.BytesIO(b"winrdp"), name)
                sftp.remove(name)
            finally:
                sftp.close()
        return True

    def upload(self, data: bytes, remote_path: str, timeout: int = 300, progress=None) -> None:
        # Ensure parent dir, then SFTP the bytes — far faster than base64 chunking.
        if self.is_posix():
            parent = remote_path.rsplit("/", 1)[0] if "/" in remote_path else "."
            self.run_sh(f"mkdir -p {shlex.quote(parent)}", timeout=30)
        else:
            self.run_ps(
                f"$d=Split-Path {ps.ps_string(remote_path)} -Parent;"
                "if($d -and -not(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null}"
            ).raise_for_status("mkdir for upload")
        with self._oplock:
            sftp = self._client.open_sftp()
            try:
                sftp.putfo(io.BytesIO(data), remote_path.replace("\\", "/"))
            finally:
                sftp.close()
        if progress is not None:
            try:
                progress(len(data), len(data))
            except Exception:  # noqa: BLE001
                pass

    def upload_sensitive(self, data: bytes, remote_path: str, timeout: int = 300,
                         progress=None) -> None:
        """SFTP carries bytes on the encrypted SSH channel, never in a remote command line."""
        self.upload(data, remote_path, timeout=timeout, progress=progress)

    def download(self, remote_path: str, timeout: int = 300) -> bytes:
        with self._oplock:
            sftp = self._client.open_sftp()
            try:
                buf = io.BytesIO()
                sftp.getfo(remote_path.replace("\\", "/"), buf)
                return buf.getvalue()
            finally:
                sftp.close()

    def discard_upload_state(self, remote_path: str, timeout: int = 60) -> None:
        return None  # SFTP uploads are one-shot; no chunk temp files to clean

    def _try_fast_download(self, remote_path: str, timeout: int) -> Optional[bytes]:
        """Fetch the whole file over one SFTP session (avoids a session open per 32 KiB chunk)."""
        return self.download(remote_path, timeout=timeout)

    def remote_stat(self, remote_path: str, timeout: int = 120) -> dict:
        path = remote_path.replace("\\", "/")
        with self._oplock:
            sftp = self._client.open_sftp()
            try:
                st = sftp.stat(path)
            finally:
                sftp.close()
        return {"size": int(st.st_size or 0),
                "mtime": int(getattr(st, "st_mtime", 0) or 0)}

    def read_remote_chunk(self, remote_path: str, offset: int, length: int,
                          timeout: int = 120) -> bytes:
        path = remote_path.replace("\\", "/")
        with self._oplock:
            sftp = self._client.open_sftp()
            try:
                with sftp.open(path, "rb") as f:
                    f.seek(int(offset))
                    return f.read(int(length))
            finally:
                sftp.close()

    def probe(self) -> bool:
        if self.is_posix():
            return True
        try:
            return self.run_ps("$true", timeout=15, idempotent=True).ok
        except Exception:
            return False

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Local (agent mode / managing the box we run on)
# ---------------------------------------------------------------------------
class LocalTransport(Transport):
    name = "local"

    def __init__(self, host: str = "localhost", console_encoding: str = "") -> None:
        self.host = host
        self._console_encoding = console_encoding

    def _fallback_encoding(self) -> str:
        return ps.local_oem_encoding()

    def _powershell_exe(self) -> str:
        return "powershell.exe" if os.name == "nt" else "pwsh"

    def run_ps(self, script: str, timeout: int = 120,
               idempotent: bool = False) -> ExecResult:
        if len(script) > _MAX_INLINE_PS:
            return self._run_ps_via_file(script, timeout)
        enc = ps.encode_command(script)
        proc = subprocess.run(
            [self._powershell_exe(), "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
            capture_output=True,
            timeout=timeout,
        )
        return ExecResult(
            self._decode_output(proc.stdout),
            self._decode_output(proc.stderr),
            proc.returncode,
        )

    def _run_ps_via_file(self, script: str, timeout: int) -> ExecResult:
        import tempfile

        fd, path = tempfile.mkstemp(suffix=".ps1")
        os.close(fd)
        with open(path, "wb") as f:
            f.write(script.encode("utf-8-sig"))
        try:
            proc = subprocess.run(
                [self._powershell_exe(), "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-File", path],
                capture_output=True, timeout=timeout,
            )
            return ExecResult(
                self._decode_output(proc.stdout),
                self._decode_output(proc.stderr),
                proc.returncode,
            )
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def run_cmd(self, command: str, timeout: int = 120) -> ExecResult:
        if os.name == "nt":
            proc = subprocess.run(["cmd.exe", "/c", command], capture_output=True, timeout=timeout)
        else:
            proc = subprocess.run(shlex.split(command), capture_output=True, timeout=timeout)
        return ExecResult(
            self._decode_output(proc.stdout),
            self._decode_output(proc.stderr),
            proc.returncode,
        )

    def file_channel(self) -> Optional[str]:
        return "local"

    def upload(self, data: bytes, remote_path: str, timeout: int = 300, progress=None) -> None:
        os.makedirs(os.path.dirname(remote_path) or ".", exist_ok=True)
        with open(remote_path, "wb") as f:
            f.write(data)
        if progress is not None:
            try:
                progress(len(data), len(data))
            except Exception:  # noqa: BLE001
                pass

    def upload_sensitive(self, data: bytes, remote_path: str, timeout: int = 300,
                         progress=None) -> None:
        """Local file I/O has no remote command line; same path as :meth:`upload`."""
        self.upload(data, remote_path, timeout=timeout, progress=progress)

    def download(self, remote_path: str, timeout: int = 300) -> bytes:
        with open(remote_path, "rb") as f:
            return f.read()

    def discard_upload_state(self, remote_path: str, timeout: int = 60) -> None:
        return None  # direct file write has no chunk temp files

    def _try_fast_download(self, remote_path: str, timeout: int) -> Optional[bytes]:
        """Read the local file once instead of opening/closing it per 32 KiB chunk."""
        return self.download(remote_path, timeout=timeout)

    def remote_stat(self, remote_path: str, timeout: int = 120) -> dict:
        st = os.stat(remote_path)
        return {"size": int(st.st_size),
                "mtime": int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))}

    def read_remote_chunk(self, remote_path: str, offset: int, length: int,
                          timeout: int = 120) -> bytes:
        with open(remote_path, "rb") as f:
            f.seek(int(offset))
            return f.read(int(length))

    def probe(self) -> bool:
        return os.name == "nt"


# ---------------------------------------------------------------------------
# SMB file transport (no exec) — used to stage the cold-start bootstrap
# ---------------------------------------------------------------------------
class SMBFiles:
    """File push/pull over the admin share (``ADMIN$`` / ``C$``) using smbprotocol.

    This has *no* command execution; it is the file half of a cold-start where WinRM and
    SSH are both off. Execution of the staged bootstrap is done by :mod:`winrdp_mcp.provision`
    via DCOM/WMI (impacket) or a scheduled-task trigger.
    """

    def __init__(self, host: str, username: str, password: str, domain: str = "",
                 connection_timeout: int = 8) -> None:
        import smbclient

        self.host = host
        self._smbclient = smbclient
        user = f"{domain}\\{username}" if domain else username
        # Bound the SMB negotiation: register_session defaults to a 60s timeout, so a box with
        # 445 open at the TCP layer but SMB filtered (common on cloud VDS) would hang the whole
        # fast-channel probe for a minute before falling back to SFTP/base64. Fail fast instead.
        smbclient.register_session(host, username=user, password=password,
                                   connection_timeout=connection_timeout)

    def _unc(self, windows_path: str) -> str:
        # C:\ProgramData\x -> \\host\C$\ProgramData\x
        drive, _, rest = windows_path.partition(":")
        rest = rest.lstrip("\\")
        return rf"\\{self.host}\{drive}$\{rest}"

    def write(self, data: bytes, windows_path: str) -> None:
        unc = self._unc(windows_path)
        parent = unc.rsplit("\\", 1)[0]
        try:
            self._smbclient.makedirs(parent, exist_ok=True)
        except Exception:
            pass
        with self._smbclient.open_file(unc, mode="wb") as f:
            f.write(data)

    def read(self, windows_path: str) -> bytes:
        with self._smbclient.open_file(self._unc(windows_path), mode="rb") as f:
            return f.read()

    def probe(self) -> bool:
        try:
            self._smbclient.listdir(rf"\\{self.host}\C$")
            return True
        except Exception:
            return False

    def close(self) -> None:
        # register_session registers a PROCESS-GLOBAL connection; without this it lives until
        # process exit (a leak when used as a WinRM fast channel or for cold-start staging).
        try:
            self._smbclient.delete_session(self.host)
        except Exception:  # noqa: BLE001
            pass


def wmi_exec(host: str, username: str, password: str, command: str, domain: str = "") -> None:
    """Fire-and-forget command execution over DCOM/WMI (Win32_Process.Create).

    Requires the optional ``impacket`` dependency and TCP 135 + high RPC ports open.
    Used only to bootstrap WinRM on a box where nothing else is reachable.
    """
    from impacket.dcerpc.v5.dcom import wmi
    from impacket.dcerpc.v5.dcomrt import DCOMConnection
    from impacket.dcerpc.v5.dtypes import NULL

    dcom = DCOMConnection(host, username, password, domain, "", "", None, oxidResolver=True)
    try:
        iinterface = dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
        login = wmi.IWbemLevel1Login(iinterface)
        services = login.NTLMLogin("//./root/cimv2", NULL, NULL)
        login.RemRelease()
        win32process, _ = services.GetObject("Win32_Process")
        win32process.Create(command, r"C:\Windows\System32", None)
    finally:
        dcom.disconnect()
