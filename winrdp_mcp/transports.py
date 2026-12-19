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
import os
import shlex
import socket
import subprocess
import threading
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
        self.run_ps(
            "$ErrorActionPreference='Stop';"
            f"$p={ps.ps_string(remote_path)};"
            "$d=Split-Path $p -Parent;"
            "if($d -and -not(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};"
            "if(Test-Path $p){Remove-Item -LiteralPath $p -Force}",
            timeout=timeout,
        ).raise_for_status("prepare upload")

        if not data:  # zero-byte file: create it directly, skip the chunk loop
            self.run_ps(
                "$ErrorActionPreference='Stop';"
                f"[IO.File]::WriteAllBytes({ps.ps_string(remote_path)},([byte[]]@()))",
                timeout=timeout,
            ).raise_for_status("write empty file")
            return

        # gzip first: the fallback's cost is round-trips, and its usual payload (a staged .ps1)
        # compresses ~3-5x, so this cuts chunk count proportionally. The box decompresses on
        # finalize. (Incompressible data costs ~18 bytes of header — negligible.)
        payload = gzip.compress(data)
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
        prep = (
            "$ErrorActionPreference='Stop';"
            f"$p={ps.ps_string(remote_path)};$t={ps.ps_string(tmp)};$s={ps.ps_string(state)};"
            "$d=Split-Path $p -Parent;"
            "if($d -and -not(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};"
            f"$want={ps.ps_string(digest)};$have=$null;"
            "if(Test-Path -LiteralPath $s){$have=(Get-Content -LiteralPath $s -Raw).Trim()};"
            "if($have -ne $want){"
            "Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue;"
            "Set-Content -LiteralPath $s -Value $want -Encoding ascii;$off=0"
            "}elseif(Test-Path -LiteralPath $t){$off=(Get-Item -LiteralPath $t).Length}else{$off=0};"
            "Write-Output $off"
        )
        r = self.run_ps(prep, timeout=timeout)
        r.raise_for_status("prepare upload")
        try:
            off = int((r.stdout or "0").strip().splitlines()[-1] or 0)
        except (ValueError, IndexError):
            off = 0
        off -= off % _CHUNK
        if off < 0 or off > n_b64:
            off = 0
        if off:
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
        # decode base64 → gunzip → write the file, all on the box.
        self.run_ps(
            "$ErrorActionPreference='Stop';"
            f"$c=[Convert]::FromBase64String((Get-Content -LiteralPath {ps.ps_string(tmp)} -Raw));"
            "$mi=New-Object System.IO.MemoryStream(,$c);"
            "$gz=New-Object System.IO.Compression.GZipStream($mi,[System.IO.Compression.CompressionMode]::Decompress);"
            "$mo=New-Object System.IO.MemoryStream;$gz.CopyTo($mo);$gz.Dispose();$mi.Dispose();"
            f"[IO.File]::WriteAllBytes({ps.ps_string(remote_path)},$mo.ToArray());$mo.Dispose();"
            f"Remove-Item -LiteralPath {ps.ps_string(tmp)},{ps.ps_string(state)} -Force",
            timeout=timeout,
        ).raise_for_status("finalize upload")

    def upload_chunked(self, data: bytes, remote_path: str, timeout: int = 300, progress=None) -> None:
        """Force the chunked fallback upload (ignoring any fast file channel)."""
        Transport.upload(self, data, remote_path, timeout=timeout, progress=progress)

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
        return "Code 400" in msg or "Code 500" in msg or "RemoteDisconnected" in msg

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
            self._apply_timeout(timeout)
            r = self._run(lambda: self._session.run_ps(script), idempotent=idempotent)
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
                r = self._run(lambda: self._session.run_cmd(
                    "powershell", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", remote]),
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
            self._apply_timeout(timeout)
            r = self._run(lambda: self._session.run_cmd("cmd.exe", ["/c", command]), idempotent=idempotent)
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
        """Chunked upload: WinRS env-var chunks when possible, else command-line chunks.

        Both share the same gzip/state temp files, so a mid-upload switch resumes cleanly.
        """
        with self._oplock:
            if data:
                try:
                    self._upload_chunked_env(data, remote_path, timeout=timeout, progress=progress)
                    return
                except Exception as e:  # noqa: BLE001
                    _log.debug("winrm %s: env chunked upload failed (%s); base64 command-line fallback",
                               self.host, e)
            Transport.upload(self, data, remote_path, timeout=timeout, progress=progress)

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
                            progress=None) -> None:
        """Gzip + base64 chunked upload over WinRS shell env vars (not argv/EncodedCommand).

        Same on-box temp/state layout as the base :meth:`Transport.upload` (so resume works
        across both paths), but each round-trip carries up to ~9 KB of compressed bytes by
        default (``WINRDP_UPLOAD_ENV_CHUNK`` base64 chars, clamped to the 32 KiB env block)
        instead of 1.6 KB on the PowerShell command line.
        """
        payload = gzip.compress(data)
        digest = hashlib.sha256(payload).hexdigest()
        b64 = base64.b64encode(payload).decode("ascii")
        chunk_size = max(1024, min(int(config.env_int("WINRDP_UPLOAD_ENV_CHUNK", 12000)), 28000))
        tmp = remote_path + ".gz.b64"
        state = remote_path + ".gz.state"
        total = len(data)
        n_b64 = len(b64)
        prep = (
            "$ErrorActionPreference='Stop';"
            f"$p={ps.ps_string(remote_path)};$t={ps.ps_string(tmp)};$s={ps.ps_string(state)};"
            "$d=Split-Path $p -Parent;"
            "if($d -and -not(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};"
            f"$want={ps.ps_string(digest)};$have=$null;"
            "if(Test-Path -LiteralPath $s){$have=(Get-Content -LiteralPath $s -Raw).Trim()};"
            "if($have -ne $want){"
            "Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue;"
            "Set-Content -LiteralPath $s -Value $want -Encoding ascii;$off=0"
            "}elseif(Test-Path -LiteralPath $t){$off=(Get-Item -LiteralPath $t).Length}else{$off=0};"
            "Write-Output $off"
        )
        r = self.run_ps(prep, timeout=timeout)
        r.raise_for_status("prepare upload")
        try:
            off = int((r.stdout or "0").strip().splitlines()[-1] or 0)
        except (ValueError, IndexError):
            off = 0
        off -= off % chunk_size
        if off < 0 or off > n_b64:
            off = 0
        if off:
            self.run_ps(
                "$ErrorActionPreference='Stop';"
                f"$f=[IO.File]::Open({ps.ps_string(tmp)},'Open','Write');"
                f"$f.SetLength({off});$f.Close()",
                timeout=timeout, idempotent=False,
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
                timeout=timeout,
            )
            rr.raise_for_status("write env chunk")
            if progress is not None:
                done = min(total, int((i + len(chunk)) / n_b64 * total))
                try:
                    progress(done, total)
                except Exception:  # noqa: BLE001 — progress must never break the upload
                    pass
        self.run_ps(
            "$ErrorActionPreference='Stop';"
            f"$c=[Convert]::FromBase64String((Get-Content -LiteralPath {ps.ps_string(tmp)} -Raw));"
            "$mi=New-Object System.IO.MemoryStream(,$c);"
            "$gz=New-Object System.IO.Compression.GZipStream($mi,[System.IO.Compression.CompressionMode]::Decompress);"
            "$mo=New-Object System.IO.MemoryStream;$gz.CopyTo($mo);$gz.Dispose();$mi.Dispose();"
            f"[IO.File]::WriteAllBytes({ps.ps_string(remote_path)},$mo.ToArray());$mo.Dispose();"
            f"Remove-Item -LiteralPath {ps.ps_string(tmp)},{ps.ps_string(state)} -Force",
            timeout=timeout,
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
