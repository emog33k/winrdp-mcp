"""Reliable large-file transfer helpers: payload obfuscation + a one-shot HTTP channel.

Two pieces live here so the tools stay thin and testable:

1. **Encoded payloads** (:func:`encode_payload` / :func:`decode_payload` and the PowerShell
   builder :func:`decode_ps_body`). A file uploaded with ``safe_transfer=True`` (or written
   with ``write_encoded``) travels as opaque XOR/base64 bytes so Defender realtime
   protection doesn't quarantine a test sample between write and launch; the box decodes it
   atomically (temp file → SHA-256 verify → move) right before use.

2. **One-shot HTTP transfer server** (:class:`TransferServer`). When SMB/SFTP are blocked
   and the WinRM chunked fallback is unusably slow (common through a proxy/VPN), the
   controller serves the file on a token-authenticated, single-URL HTTP endpoint and the
   box pulls it with .NET ``HttpWebRequest`` (TLS 1.2/1.3, Range resume, optional gzip).
   The server only answers the secret path, binds to the operator's interface for the
   target host (or an explicit bind), and is torn down in a ``finally``.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import http.server
import os
import secrets
import socket
import socketserver
import threading
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from . import ps

ENCODINGS = ("none", "base64", "gzip", "xor", "gzip+xor")
_HTTP_CHUNK = 64 * 1024


def normalize_encoding(encoding: str) -> str:
    enc = (encoding or "xor").strip().lower()
    aliases = {
        "raw": "none", "plain": "none", "b64": "base64", "gz": "gzip",
        "x": "xor", "gz+xor": "gzip+xor", "xor+gzip": "gzip+xor",
        "gzip+xor": "gzip+xor",
    }
    enc = aliases.get(enc, enc)
    if enc not in ENCODINGS:
        raise ValueError(f"encoding must be one of {list(ENCODINGS)}, got {encoding!r}")
    return enc


def _validate_key(key: str) -> str:
    key = (key or "").strip().lower()
    if not key:
        return ""
    if len(key) % 2 or len(key) > 256:
        raise ValueError("key must be an even-length hex string (up to 128 bytes)")
    try:
        bytes.fromhex(key)
    except ValueError as e:
        raise ValueError(f"key must be hex: {e}") from e
    return key


def _xor(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    n = len(key)
    return bytes(b ^ key[i % n] for i, b in enumerate(data))


def encode_payload(data: bytes, encoding: str = "xor", key: str = "") -> tuple[bytes, dict]:
    """Encode raw bytes for transport. Returns (encoded_bytes, metadata)."""
    enc = normalize_encoding(encoding)
    key = _validate_key(key)
    sha = hashlib.sha256(data).hexdigest()
    used_key = ""
    body = data
    if enc in ("gzip", "gzip+xor"):
        body = gzip.compress(data)
    if enc in ("xor", "gzip+xor"):
        if not key:
            key = os.urandom(16).hex()
        key = key.lower()
        used_key = key
        body = _xor(body, bytes.fromhex(key))
    if enc != "none":
        body = base64.b64encode(body)
    meta = {
        "encoding": enc,
        "key": used_key,
        "sha256": sha,
        "raw_bytes": len(data),
        "encoded_bytes": len(body),
    }
    return body, meta


def decode_payload(encoded: bytes, encoding: str, key: str = "") -> bytes:
    enc = normalize_encoding(encoding)
    key = _validate_key(key)
    body = encoded
    if enc != "none":
        body = base64.b64decode(body)
    if enc in ("xor", "gzip+xor"):
        if not key:
            raise ValueError("xor-encoded payload requires its key")
        body = _xor(body, bytes.fromhex(key))
    if enc in ("gzip", "gzip+xor"):
        body = gzip.decompress(body)
    return body


# C# XOR helper compiled once per PowerShell process (fast even for multi-MB samples).
# Keep the modulo out of the loop: on some Windows PowerShell 5.1 hosts Add-Type/csc throws
# a BadImageFormatException for ``i % n`` inside this method, so wrap a running index.
_XOR_CS = (
    "public class WinRDPXor{"
    "public static byte[] Apply(byte[] d, byte[] k){"
    "if(k==null||k.Length==0)return d;"
    "byte[] o=new byte[d.Length];int n=k.Length;int j=0;"
    "for(int i=0;i<d.Length;i++){o[i]=(byte)(d[i]^k[j]);if(++j>=n)j=0;}"
    "return o;}}"
)


def decode_ps_body(
    encoded_path: str,
    dest_path: str,
    *,
    encoding: str = "xor",
    key: str = "",
    expected_sha256: str = "",
    cleanup_encoded: bool = True,
) -> str:
    """PowerShell body that decodes ``encoded_path`` into ``dest_path`` atomically.

    Leaves ``$__dec_sha`` (hex SHA-256) and ``$__dec_bytes`` set for the caller's ``$result``.
    A mismatch against ``expected_sha256`` (if supplied) removes the temp file and throws,
    leaving any existing destination untouched.
    """
    enc = normalize_encoding(encoding)
    key = _validate_key(key)
    rid = secrets.token_hex(4)
    tmp = f"{dest_path}.winrdp_dec_{rid}.tmp"
    parts: list[str] = [
        "$ErrorActionPreference='Stop';",
        f"$ep={ps.ps_string(encoded_path)};$dp={ps.ps_string(dest_path)};$tmp={ps.ps_string(tmp)};",
        "$d=Split-Path $dp -Parent;"
        "if($d -and -not(Test-Path -LiteralPath $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};",
    ]
    if enc == "none":
        parts.append("$b=[IO.File]::ReadAllBytes($ep);")
    else:
        parts.append("$b=[Convert]::FromBase64String(([IO.File]::ReadAllText($ep)));")
    if enc in ("xor", "gzip+xor"):
        if not key:
            raise ValueError("xor encoding requires a key")
        parts.append(
            "if(-not ('WinRDPXor' -as [type])){Add-Type -TypeDefinition " + ps.ps_string(_XOR_CS) + "};"
            f"$kb=New-Object byte[] {len(key) // 2};"
            f"for($i=0;$i -lt {len(key) // 2};$i++){{$kb[$i]=[Convert]::ToByte({ps.ps_string(key)}.Substring($i*2,2),16)}};"
            "$b=[WinRDPXor]::Apply($b,$kb);"
        )
    if enc in ("gzip", "gzip+xor"):
        parts.append(
            "$mi=New-Object System.IO.MemoryStream(,$b);"
            "$gz=New-Object System.IO.Compression.GZipStream($mi,[System.IO.Compression.CompressionMode]::Decompress);"
            "$mo=New-Object System.IO.MemoryStream;$gz.CopyTo($mo);$gz.Dispose();$mi.Dispose();"
            "$b=$mo.ToArray();$mo.Dispose();"
        )
    parts.extend([
        "try{[IO.File]::WriteAllBytes($tmp,$b);"
        "$__dec_sha=(Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToUpper();"
        f"$__want={ps.ps_string(expected_sha256.upper())};"
        "if($__want -and $__dec_sha -ne $__want){throw \"decoded SHA-256 mismatch: got $__dec_sha expected $__want\"};"
        "Move-Item -LiteralPath $tmp -Destination $dp -Force;"
        "$__dec_bytes=(Get-Item -LiteralPath $dp).Length"
        "}catch{Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue;throw}"
        + (";Remove-Item -LiteralPath $ep -Force -ErrorAction SilentlyContinue" if cleanup_encoded else "")
    ])
    return ";".join(parts)


# ---------------------------------------------------------------------------
# One-shot HTTP transfer server
# ---------------------------------------------------------------------------
def local_ip_for(remote_host: str) -> str:
    """Best-effort operator IP that can reach ``remote_host`` (UDP connect, no packets)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.connect((remote_host, 9))
            return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


class _FastHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer without the reverse-DNS lookup in HTTPServer.server_bind().

    ``HTTPServer.server_bind`` calls ``socket.getfqdn()``, which on Windows can stall for
    10+ seconds on a slow/offline resolver before the server even starts listening. We never
    use ``server_name`` for anything beyond logging, so bind directly.
    """

    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


class TransferServer:
    """Single-file, token-authenticated HTTP server with Range support.

    Usage::

        with TransferServer(file_path, token=...) as srv:
            url = srv.url_for(operator_ip)
            # tell the box to GET url
    """

    def __init__(self, source: str | os.PathLike, *, bind: str = "0.0.0.0",
                 port: int = 0, token: Optional[str] = None,
                 content_type: str = "application/octet-stream") -> None:
        self.source = Path(source)
        self.total = self.source.stat().st_size
        self.token = token or secrets.token_urlsafe(24)
        self.content_type = content_type
        self.bind = bind
        self.requested_port = int(port)
        self.port = 0
        self._server: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.requests: list[dict] = []
        self._lock = threading.Lock()

    def _make_handler(self):
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002,D401 - quiet
                return

            def _authorized(self) -> bool:
                path = urlsplit(self.path).path
                return path == f"/x/{owner.token}"

            def _serve(self, head_only: bool = False) -> None:
                if not self._authorized():
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                start, end = 0, owner.total - 1
                status = 200
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes=") and owner.total > 0:
                    spec = rng.split("=", 1)[1].split(",", 1)[0].strip()
                    try:
                        if spec.startswith("-"):
                            n = int(spec[1:])
                            start = max(0, owner.total - n)
                        else:
                            a, _, b = spec.partition("-")
                            start = int(a)
                            if b:
                                end = min(int(b), owner.total - 1)
                        if start < 0 or start >= owner.total or start > end:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{owner.total}")
                            self.send_header("Content-Length", "0")
                            self.end_headers()
                            return
                        status = 206
                    except ValueError:
                        start, end = 0, owner.total - 1
                length = max(0, end - start + 1) if owner.total else 0
                self.send_response(status)
                self.send_header("Content-Type", owner.content_type)
                self.send_header("Content-Length", str(length))
                self.send_header("Accept-Ranges", "bytes")
                if status == 206:
                    self.send_header("Content-Range", f"bytes {start}-{end}/{owner.total}")
                self.end_headers()
                sent = 0
                if not head_only and length:
                    with owner._lock:
                        owner.requests.append({"range_start": start, "range_end": end,
                                               "status": status})
                    with owner.source.open("rb") as f:
                        f.seek(start)
                        remaining = length
                        while remaining > 0:
                            buf = f.read(min(_HTTP_CHUNK, remaining))
                            if not buf:
                                break
                            self.wfile.write(buf)
                            sent += len(buf)
                            remaining -= len(buf)

            def handle(self):
                try:
                    super().handle()
                except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                    pass

            def do_GET(self):  # noqa: N802
                self._serve(False)

            def do_HEAD(self):  # noqa: N802
                self._serve(True)

        return Handler

    def start(self) -> "TransferServer":
        server = _FastHTTPServer((self.bind, self.requested_port), self._make_handler())
        self._server = server
        self.port = server.server_address[1]
        self._thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                                        daemon=True)
        self._thread.start()
        return self

    def url_for(self, operator_ip: str) -> str:
        host = operator_ip
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.port}/x/{self.token}"

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                self._server.server_close()
            except Exception:  # noqa: BLE001
                pass
            self._server = None
        if self._thread is not None:
            try:
                self._thread.join(timeout=5)
            except Exception:  # noqa: BLE001
                pass
            self._thread = None

    def __enter__(self) -> "TransferServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


def firewall_rule_add(port: int, remote_ip: str = "", name: Optional[str] = None) -> dict:
    """Best-effort Windows Firewall inbound allow rule on the OPERATOR for a transfer port.

    Only called when the operator explicitly opts in (``allow_firewall=True``). Returns a
    dict describing what happened; failures are reported, never raised.
    """
    import subprocess

    if os.name != "nt":
        return {"ok": False, "skipped": True, "reason": "not Windows"}
    rule_name = name or f"winrdp-mcp-xfer-{port}"
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
           f"name={rule_name}", "dir=in", "action=allow", "protocol=TCP",
           f"localport={int(port)}", "profile=any"]
    if remote_ip:
        cmd.append(f"remoteip={remote_ip}")
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=15)
        return {"ok": r.returncode == 0, "name": rule_name,
                "stderr": r.stderr.decode("utf-8", "replace").strip()[:300]}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "name": rule_name, "error": str(e)}


def firewall_rule_delete(name: str) -> dict:
    import subprocess

    if os.name != "nt" or not name:
        return {"ok": True, "skipped": True}
    try:
        r = subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule",
                            f"name={name}"], capture_output=True, timeout=15)
        return {"ok": r.returncode == 0}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


def http_pull_ps_body(
    url: str,
    dest_path: str,
    *,
    expected_sha256: str = "",
    expected_size: int = 0,
    gzip_encoded: bool = False,
    resume: bool = True,
    timeout: int = 300,
    headers: Optional[dict] = None,
    max_redirects: int = 8,
    delete_part_on_mismatch: bool = True,
) -> str:
    """PowerShell body that downloads ``url`` to ``dest_path`` with Range resume.

    Uses .NET ``HttpWebRequest`` (TLS 1.2/1.3, redirects, Range). Writes to
    ``<dest>.winrdp_http.part``, verifies SHA-256, optionally gunzips, then moves into place
    atomically. Leaves ``$__http_*`` variables for the caller's ``$result``.
    """
    # Deterministic part path so a retried/re-called download with resume=True continues
    # from the bytes already received instead of starting over.
    part = f"{dest_path}.winrdp_http.part"
    out_tmp = f"{dest_path}.winrdp_http.out"
    sha_upper = (expected_sha256 or "").upper()
    body: list[str] = [
        "$ErrorActionPreference='Stop';",
        "try{[Net.ServicePointManager]::SecurityProtocol="
        "[Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13}catch{"
        "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12};",
        f"$u={ps.ps_string(url)};$dp={ps.ps_string(dest_path)};$part={ps.ps_string(part)};"
        f"$out={ps.ps_string(out_tmp)};$want={ps.ps_string(sha_upper)};",
        "$d=Split-Path $dp -Parent;"
        "if($d -and -not(Test-Path -LiteralPath $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};",
        "Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue;",
        f"$resume={'$true' if resume else '$false'};$off=0;"
        "if($resume -and (Test-Path -LiteralPath $part)){$off=(Get-Item -LiteralPath $part).Length};",
        "$req=[Net.HttpWebRequest]::Create($u);"
        "$req.AllowAutoRedirect=$true;"
        f"$req.MaximumAutomaticRedirections={max(0, min(int(max_redirects), 50))};"
        "$req.UserAgent='winrdp-mcp';"
        f"$req.Timeout={max(60, min(int(timeout), 3600)) * 1000};"
        f"$req.ReadWriteTimeout={max(60, min(int(timeout), 3600)) * 1000};",
    ]
    if headers:
        for k, v in headers.items():
            ks = str(k).replace("\r", "").replace("\n", "")
            vs = str(v).replace("\r", "").replace("\n", "")
            body.append(f"try{{$req.Headers[{ps.ps_string(ks)}]={ps.ps_string(vs)}}}catch{{}};")
    body.extend([
        "if($off -gt 0){[void]$req.AddRange($off)};",
        "try{$resp=$req.GetResponse()}catch{"
        "$er=$_.Exception;"
        "if($er.Response){$sc=[int]$er.Response.StatusCode}else{$sc=0};"
        "throw \"HTTP download failed (status=$sc): $($er.Message)\"};",
        "$sc=[int]$resp.StatusCode;$finalUrl=$resp.ResponseUri.AbsoluteUri;"
        "$append=($off -gt 0 -and $sc -eq 206);",
        "if(-not $append){$off=0};",
        "$fs=[IO.File]::Open($part,$(if($append){'Append'}else{'Create'}),'Write');"
        "try{$resp.GetResponseStream().CopyTo($fs)}finally{$fs.Dispose();$resp.Close()};",
        "$dl=(Get-Item -LiteralPath $part).Length;",
        "$b=if(" + ("$true" if gzip_encoded else "$false") + "){"
        "$in=[IO.File]::OpenRead($part);"
        "$gz=New-Object System.IO.Compression.GZipStream($in,[System.IO.Compression.CompressionMode]::Decompress);"
        "$o=[IO.File]::Create($out);try{$gz.CopyTo($o)}finally{$o.Dispose();$gz.Dispose();$in.Dispose()};"
        "$o2=Get-Item -LiteralPath $out;Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue;"
        "$o2}else{Get-Item -LiteralPath $part};",
        "$__http_sha=(Get-FileHash -LiteralPath $b.FullName -Algorithm SHA256).Hash.ToUpper();"
        f"$__wantSize={int(expected_size or 0)};"
        "if($__wantSize -gt 0 -and $b.Length -ne $__wantSize){"
        "Remove-Item -LiteralPath $b.FullName -Force -ErrorAction SilentlyContinue;"
        "throw \"downloaded size mismatch: got $($b.Length) expected $__wantSize\"};"
        "if($want -and $__http_sha -ne $want){"
        "if(" + ("$true" if delete_part_on_mismatch else "$false") + "){"
        "Remove-Item -LiteralPath $b.FullName -Force -ErrorAction SilentlyContinue};"
        "throw \"downloaded SHA-256 mismatch: got $__http_sha expected $want\"};",
        "if([IO.File]::Exists($dp)){[IO.File]::Replace($b.FullName,$dp,"
        "[System.Management.Automation.Language.NullString]::Value)}"
        "else{[IO.File]::Move($b.FullName,$dp)};"
        "$__http_bytes=(Get-Item -LiteralPath $dp).Length;"
        "$__http_status=$sc;$__http_final_url=$finalUrl;"
        "$__http_resumed=($off -gt 0);$__http_downloaded_bytes=$dl;"
        "Remove-Item -LiteralPath $part,$out -Force -ErrorAction SilentlyContinue;",
    ])
    return ";".join(body)
