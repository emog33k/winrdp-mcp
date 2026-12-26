"""File-system tools: list, read, write, search, upload, download, delete, mkdir."""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import os
import shlex
import tempfile
import time
from typing import Optional

from .. import config, localscan, log, ps, transfer
from ..config import REMOTE_TMP
from ..localscan import MB
from ..models import ExecResult
from ..progress import Context, Progress
from ..transports import DownloadVerificationError, TransportError, transfer_eta_seconds
from . import _validate as V

# Channels that move a file in one shot. Anything else is chunked base64 over WinRM
# (~0.4 MB/s), where a "just upload it" of 50 MB is two minutes of silence — hence the
# much tighter default size guard below.
_FAST_CHANNELS = {"smb", "sftp", "local", "http"}
_AUTO_LIMIT_MB = {True: 1024.0, False: 25.0}


def _size_limit_mb(channel: Optional[str], max_mb: Optional[float]) -> float:
    """Resolve the transfer size ceiling. ``max_mb=None`` auto-sizes it from the channel
    (generous over SMB/SFTP/local, tight over chunked WinRM); ``max_mb<=0`` disables it."""
    if max_mb is None:
        return _AUTO_LIMIT_MB[channel in _FAST_CHANNELS]
    return float(max_mb)


def _eta(seconds: float) -> str:
    if seconds < 90:
        return f"~{int(seconds)}s"
    return f"~{seconds / 60:.1f}min"


def _too_big(what: str, total_bytes: int, channel: Optional[str], limit_mb: float,
             hint: str, extra: Optional[dict] = None) -> dict:
    """The refusal every size guard returns: what it is, why it stopped, how to proceed."""
    eta = transfer_eta_seconds(total_bytes, channel)
    out = {
        "ok": False,
        "needs_confirmation": True,
        "reason": (f"{what} is {total_bytes / MB:.1f} MB over the "
                   f"'{channel or 'chunked (slow WinRM base64)'}' channel ({_eta(eta)}), "
                   f"above the {limit_mb:g} MB guard — nothing was transferred"),
        "total_mb": round(total_bytes / MB, 2),
        "limit_mb": limit_mb,
        "channel": channel or "chunked",
        "estimated_seconds": round(eta, 1),
        "hint": hint,
    }
    out.update(extra or {})
    return out


def _remote_sha256(t, remote_path: str) -> str:
    """SHA-256 of a remote file as lowercase hex (empty string if it could not be read)."""
    try:
        if getattr(t, "is_posix", lambda: False)():
            vr = t.run_sh(f"sha256sum {shlex.quote(remote_path)} | cut -d' ' -f1", timeout=60)
        else:
            vr = t.run_ps(
                f"(Get-FileHash -LiteralPath {ps.ps_string(remote_path)} -Algorithm SHA256).Hash",
                timeout=60, idempotent=True)
    except Exception:  # noqa: BLE001 — caller reports the verification failure
        return ""
    return ((vr.stdout or "").strip().splitlines() or [""])[-1].strip().upper()


def _local_sha256(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                h.update(block)
    except OSError:
        return ""
    return h.hexdigest()


def _safe_rel_path(rel: str) -> bool:
    rel = rel.replace("\\", "/")
    if not rel or rel.startswith("/") or (len(rel) > 1 and rel[1] == ":"):
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def _remote_tree_manifest(ctx, host, t, root: str, timeout: int = 300) -> dict:
    """Map relative POSIX path -> {size, mtime(epoch seconds)} for files under ``root``."""
    out: dict = {}
    try:
        if getattr(t, "is_posix", lambda: False)():
            q = shlex.quote
            r = t.run_sh(
                f"if [ -d {q(root)} ]; then find {q(root)} -type f "
                "-exec stat -c '%s\\t%Y\\t%n' {} + 2>/dev/null; fi", timeout=timeout)
            prefix = root.rstrip("/") + "/"
            for line in (r.stdout or "").splitlines():
                parts = line.split("\t", 2)
                if len(parts) != 3:
                    continue
                try:
                    size, mtime = int(parts[0]), int(float(parts[1]))
                except ValueError:
                    continue
                full = parts[2]
                if full.startswith(prefix):
                    out[full[len(prefix):].replace("\\", "/")] = {
                        "size": size, "mtime": mtime}
            return out
        body = (
            f"$root={ps.ps_string(root)};$result=@();"
            "if(Test-Path -LiteralPath $root -PathType Container){"
            "$root=(Resolve-Path -LiteralPath $root).ProviderPath;"
            "$result=@(Get-ChildItem -LiteralPath $root -Recurse -File -Force "
            "-ErrorAction SilentlyContinue|ForEach-Object{"
            "@{path=$_.FullName.Substring($root.Length).TrimStart('\\').Replace('\\','/');"
            "size=$_.Length;"
            "mtime=[int64](($_.LastWriteTimeUtc-[datetime]'1970-01-01T00:00:00Z').TotalSeconds)}})}"
        )
        rows = ps.as_list(ctx.exec_json(body, host=host, timeout=timeout))
        for row in rows:
            if not isinstance(row, dict):
                continue
            rel = str(row.get("path") or "").replace("\\", "/")
            if not _safe_rel_path(rel):
                continue
            try:
                out[rel] = {"size": int(row.get("size") or 0),
                            "mtime": int(row.get("mtime") or 0)}
            except (TypeError, ValueError):
                continue
    except Exception:  # noqa: BLE001 — treat unreadable manifest as empty (full sync)
        return {}
    return out


def _remote_hashes(ctx, host, t, root: str, rels: list[str], timeout: int = 300) -> dict:
    """SHA-256 (lowercase hex) for the given relative paths under ``root``, on the box."""
    out: dict = {}
    rels = [r for r in rels if _safe_rel_path(r)]
    if not rels:
        return out
    try:
        if getattr(t, "is_posix", lambda: False)():
            prefix = root.rstrip("/") + "/"
            paths = [prefix + r for r in rels]
            cmd = "sha256sum -- " + " ".join(shlex.quote(p) for p in paths)
            r = t.run_sh(cmd, timeout=timeout)
            for line in (r.stdout or "").splitlines():
                parts = line.split("  ", 1)
                if len(parts) != 2:
                    continue
                digest, full = parts[0].strip().lower(), parts[1]
                if full.startswith(prefix):
                    out[full[len(prefix):].replace("\\", "/")] = digest
            return out
        literals = ",".join(ps.ps_string(r) for r in rels)
        body = (
            f"$root={ps.ps_string(root)};$rels=@({literals});$out=@{{}};"
            "foreach($r in $rels){"
            "$p=Join-Path $root ($r.Replace('/','\\'));"
            "if(Test-Path -LiteralPath $p -PathType Leaf){"
            "$out[$r]=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}};"
            "$result=$out"
        )
        data = ctx.exec_json(body, host=host, timeout=timeout)
        if isinstance(data, dict):
            for k, v in data.items():
                out[str(k).replace("\\", "/")] = str(v or "").lower()
    except Exception:  # noqa: BLE001 — missing hashes simply mark files changed
        return out
    return out


def _remote_delete_rel_files(ctx, host, t, root: str, rels: list[str],
                             timeout: int = 300) -> int:
    safe = [r for r in dict.fromkeys(rels) if _safe_rel_path(r)]
    if not safe:
        return 0
    try:
        if getattr(t, "is_posix", lambda: False)():
            prefix = root.rstrip("/") + "/"
            paths = [prefix + r for r in safe]
            await_rc = t.run_sh("rm -f -- " + " ".join(shlex.quote(p) for p in paths),
                                timeout=timeout)
            return len(safe) if await_rc.ok else 0
        literals = ",".join(ps.ps_string(r) for r in safe)
        body = (
            f"$root={ps.ps_string(root)};$rels=@({literals});$n=0;"
            "foreach($r in $rels){"
            "$p=Join-Path $root ($r.Replace('/','\\'));"
            "if(Test-Path -LiteralPath $p -PathType Leaf){"
            "Remove-Item -LiteralPath $p -Force;$n++}};"
            "$result=@{deleted=$n}"
        )
        data = ctx.exec_json(body, host=host, timeout=timeout)
        return int((data or {}).get("deleted", 0)) if isinstance(data, dict) else 0
    except Exception:  # noqa: BLE001
        return 0


def _json_ctx(ctx, body: str, host, *, as_user: bool = False,
              session_id: Optional[int] = None, elevated: bool = False,
              timeout: int = 120):
    r = ctx.exec_ps(ps.wrap_json(body), host=host, elevated=elevated, as_user=as_user,
                    session_id=session_id, timeout=timeout)
    return ps.parse_json(r.stdout)


def _execute_remote(ctx, host, path: str, *, args: str = "", cwd: str = "",
                    wait: bool = True, elevated: bool = False, as_user: bool = False,
                    session_id: Optional[int] = None, timeout: int = 300,
                    hidden: bool = False) -> dict:
    """Run a just-materialized file on the box (waiting captures stdout/stderr/rc)."""
    if wait:
        cmd = f"& {ps.ps_string(path)} {args}".strip()
        r = ctx.exec_ps(cmd, host=host, elevated=elevated, as_user=as_user,
                        session_id=session_id, timeout=timeout)
        limit = config.resolve_max_output(0)
        out, cut_out, out_bytes = ps.cap_output(r.stdout, limit)
        err, cut_err, err_bytes = ps.cap_output(r.stderr, limit)
        return {"waited": True, "stdout": out, "stderr": err, "rc": r.rc,
                "exit_code": r.rc, "truncated": cut_out or cut_err,
                "stdout_bytes": out_bytes, "stderr_bytes": err_bytes}
    parts = [f"$p=Start-Process -FilePath {ps.ps_string(path)} -PassThru"]
    if args:
        parts.append(f" -ArgumentList {ps.ps_string(args)}")
    if cwd:
        parts.append(f" -WorkingDirectory {ps.ps_string(cwd)}")
    if hidden:
        parts.append(" -WindowStyle Hidden")
    body = (";".join(parts) +
            ";$result=@{launched=$true;pid=$p.Id;path=" + ps.ps_string(path) + "}")
    out = _json_ctx(ctx, body, host, as_user=as_user, session_id=session_id,
                    elevated=elevated, timeout=60)
    out = dict(out) if isinstance(out, dict) else {"raw": out}
    out.setdefault("waited", False)
    return out


def _decode_remote(ctx, host, encoded_path: str, dest_path: str, *, encoding: str,
                   key: str, expected_sha256: str, cleanup_encoded: bool,
                   timeout: int = 300) -> dict:
    body = transfer.decode_ps_body(
        encoded_path, dest_path, encoding=encoding, key=key,
        expected_sha256=expected_sha256, cleanup_encoded=cleanup_encoded)
    body += (";$result=@{path=" + ps.ps_string(dest_path) +
             ";sha256=$__dec_sha;bytes=$__dec_bytes;encoding=" +
             ps.ps_string(transfer.normalize_encoding(encoding)) + "}")
    out = ctx.exec_json(body, host=host, timeout=timeout)
    if isinstance(out, dict) and "error" in out and cleanup_encoded:
        try:
            t = ctx.transport_for(host)
            if getattr(t, "is_posix", lambda: False)():
                t.run_sh(f"rm -f {shlex.quote(encoded_path)}", timeout=30)
            else:
                t.run_ps(f"Remove-Item -LiteralPath {ps.ps_string(encoded_path)} -Force "
                         "-ErrorAction SilentlyContinue", timeout=30)
        except Exception:  # noqa: BLE001
            pass
    return out if isinstance(out, dict) else {"raw": out}


def _http_bind_and_advertised(http_bind: Optional[str], target_host: str,
                              http_host: Optional[str]) -> tuple[str, str]:
    """Resolve the controller HTTP server bind address and the URL host advertised to the box.

    Default/auto binds only the operator interface IP routed to ``target_host`` (loopback for
    a local target) instead of exposing the transfer server on 0.0.0.0. An explicit wildcard
    bind is respected, and advertised URL host follows ``http_host``/explicit bind.
    """
    target = (target_host or "").strip()
    target_lc = target.lower()
    target_local = target_lc in ("", "localhost", "127.0.0.1", "::1")
    raw = (http_bind if http_bind is not None else config.http_transfer_bind() or "").strip()
    if not raw or raw.lower() == "auto":
        if target_local:
            bind = "127.0.0.1"
        else:
            routed = transfer.local_ip_for(target)
            bind = routed if routed and not routed.startswith("127.") and routed != "::1" else "0.0.0.0"
    else:
        bind = raw
    if http_host:
        adv = http_host
    elif bind in ("127.0.0.1", "localhost", "::1"):
        adv = "127.0.0.1"
    elif target_local and bind in ("0.0.0.0", "::", ""):
        adv = "127.0.0.1"
    elif bind in ("0.0.0.0", "::", ""):
        adv = transfer.local_ip_for(target)
    else:
        adv = bind
    return bind, adv


def _http_upload(ctx, host, t, local_path: str, remote_path: str, data: bytes,
                 sha: str, *, compress: bool = True, timeout: int = 900,
                 resume: bool = True, http_bind: Optional[str] = None,
                 http_port: Optional[int] = None, http_host: Optional[str] = None,
                 allow_firewall: bool = False, progress=None) -> dict:
    """Serve ``data`` on a one-shot controller HTTP endpoint and have the box pull it.

    The box downloads with Range resume via .NET HttpWebRequest, verifies SHA-256 on-box,
    then moves the file into place. Paths: server binds to ``http_bind`` (default
    ``WINRDP_HTTP_TRANSFER_BIND`` or auto = operator IP routed to the box; loopback for a
    local target); URL advertises ``http_host`` or that same interface IP.
    """
    if getattr(t, "is_posix", lambda: False)():
        return {"ok": False, "channel": "http", "needs_confirmation": False,
                "reason": "http transfer channel is Windows/PowerShell only; use SFTP on POSIX"}
    gz_path: Optional[str] = None
    source = local_path
    gzip_encoded = False
    if compress and data:
        gz = gzip.compress(data, mtime=0)
        if len(gz) < len(data):
            fd, gz_path = tempfile.mkstemp(prefix="winrdp_http_", suffix=".gz")
            os.close(fd)
            with open(gz_path, "wb") as f:
                f.write(gz)
            source = gz_path
            gzip_encoded = True
    port = int(http_port) if http_port is not None else config.http_transfer_port()
    try:
        h = ctx.resolve(host)
        target_host = getattr(h, "host", "") or ""
    except Exception:  # noqa: BLE001
        target_host = ""
    bind, adv = _http_bind_and_advertised(http_bind, target_host, http_host)
    rule: Optional[dict] = None
    try:
        started = time.time()
        with transfer.TransferServer(source, bind=bind, port=port) as srv:
            if allow_firewall and bind not in ("127.0.0.1", "localhost", "::1"):
                rname = f"winrdp-mcp-xfer-{srv.port}"
                rule = transfer.firewall_rule_add(
                    srv.port, "" if target_host in ("", "localhost") else target_host, rname)
            url = srv.url_for(adv)
            body = transfer.http_pull_ps_body(
                url, remote_path, expected_sha256=sha, gzip_encoded=gzip_encoded,
                resume=resume, timeout=timeout)
            body += (
                ";$fi=Get-Item -LiteralPath $dp;"
                "$result=@{path=$fi.FullName;bytes=$__http_bytes;sha256=$__http_sha;"
                "status=$__http_status;final_url=$__http_final_url;resumed=$__http_resumed;"
                "downloaded_bytes=$__http_downloaded_bytes}"
            )
            if progress is not None:
                try:
                    progress(0, len(data))
                except Exception:  # noqa: BLE001
                    pass
            if getattr(t, "name", "") == "local":
                r = t.run_ps(ps.wrap_json(body), timeout=max(int(timeout), 60) + 30)
            else:
                r = ctx.run_long(ps.wrap_json(body), host=host, timeout=timeout)
            data_out = ps.parse_json(r.stdout)
        secs = max(time.time() - started, 0.001)
        if not isinstance(data_out, dict) or ("error" in data_out and "bytes" not in data_out):
            err = (data_out or {}).get("error") if isinstance(data_out, dict) else data_out
            return {"ok": False, "channel": "http", "remote_path": remote_path,
                    "error": log.redact(f"HTTP transfer failed: {err}"),
                    "bind": bind, "http_host": adv, "http_port": srv.port,
                    "hint": "The box must reach http_host:http_port on the controller. "
                            "Check routing/NAT and firewall or use channel=chunked."}
        remote_sha = str(data_out.get("sha256") or "").upper()
        if (remote_sha and remote_sha != sha.upper()) or int(data_out.get("bytes") or 0) != len(data):
            return {"ok": False, "channel": "http", "remote_path": remote_path,
                    "error": "HTTP upload verification failed: remote SHA-256/size mismatch",
                    "sha256": sha, "remote_sha256": remote_sha or None}
        if progress is not None:
            try:
                progress(len(data), len(data))
            except Exception:  # noqa: BLE001
                pass
        out = {
            "ok": True, "remote_path": remote_path, "bytes": len(data),
            "channel": "http", "seconds": round(secs, 1),
            "mbps": round(len(data) / MB / secs, 2), "sha256": sha, "verified": True,
            "compressed": gzip_encoded,
            "wire_bytes": (srv.total if gzip_encoded else len(data)),
            "downloaded_bytes": data_out.get("downloaded_bytes"),
            "resumed": bool(data_out.get("resumed")),
            "http_status": data_out.get("status"),
            "final_url": data_out.get("final_url"),
        }
        if rule:
            out["firewall"] = rule
        return out
    except Exception as e:  # noqa: BLE001 — caller decides whether to fall back
        return {"ok": False, "channel": "http", "remote_path": remote_path,
                "error": log.redact(f"HTTP transfer failed: {type(e).__name__}: {str(e)[:1000]}")}
    finally:
        if gz_path:
            try:
                os.remove(gz_path)
            except OSError:
                pass
        if rule and rule.get("ok") and rule.get("name"):
            transfer.firewall_rule_delete(rule["name"])


def register(mcp, ctx) -> None:
    @mcp.tool
    def file_list(path: str, host: Optional[str] = None, limit: int = 1000) -> list:
        """List a directory on a box (files and folders with size and mtime). Capped at
        `limit` entries so a huge directory can't flood the context."""
        body = (
            f"$result=@(Get-ChildItem -LiteralPath {ps.ps_string(path)} -Force|"
            f"Select-Object -First {int(limit)}|ForEach-Object{{@{{"
            "name=$_.Name;is_dir=$_.PSIsContainer;"
            "size=if($_.PSIsContainer){0}else{$_.Length};"
            "modified=$_.LastWriteTimeUtc.ToString('o');"
            "attributes=$_.Attributes.ToString()}})"
        )
        return ps.as_list(ctx.exec_json(body, host=host))

    @mcp.tool
    def file_read(path: str, host: Optional[str] = None, max_bytes: int = 1_000_000) -> dict:
        """Read a text file from a box (UTF-8). Truncates at max_bytes."""
        body = (
            f"$p={ps.ps_string(path)};$fi=Get-Item -LiteralPath $p;"
            f"$bytes=[IO.File]::ReadAllBytes($p);"
            f"if($bytes.Length -gt {int(max_bytes)}){{$bytes=$bytes[0..{int(max_bytes)-1}];$trunc=$true}}else{{$trunc=$false}};"
            "$text=[Text.Encoding]::UTF8.GetString($bytes);"
            "$result=@{path=$fi.FullName;size=$fi.Length;truncated=$trunc;content=$text}"
        )
        return ctx.exec_json(body, host=host, timeout=120)

    @mcp.tool
    def file_write(path: str, content: str, host: Optional[str] = None, append: bool = False,
                   binary: bool = False) -> dict:
        """Write (or append) a file on a box. binary=True treats content as base64 and writes raw bytes; otherwise content is UTF-8 text. Non-append writes use the SMB/SFTP fast channel when available."""
        t = ctx.transport_for(host)
        if binary:
            import base64 as _b64
            data = _b64.b64decode(content)
            t.upload(data, path)
            return {"ok": True, "path": path, "bytes": len(data), "binary": True}
        if append:
            # Use .NET AppendAllText with BOM-less UTF-8 so appended bytes are exact and
            # match the non-append (raw upload) path — Add-Content -Encoding utf8 prepends
            # a BOM on first write in Windows PowerShell 5.1.
            r = t.run_ps(
                f"$p={ps.ps_string(path)};$d=Split-Path $p -Parent;"
                "if($d -and -not(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};"
                f"[IO.File]::AppendAllText($p,{ps.ps_string(content)},[Text.UTF8Encoding]::new($false))",
                timeout=120,
            )
            return {"ok": r.ok, "path": path, "stderr": r.stderr}
        t.upload(content.encode("utf-8"), path)
        return {"ok": True, "path": path, "bytes": len(content.encode("utf-8"))}

    @mcp.tool
    def file_search(path: str, pattern: str = "*", host: Optional[str] = None,
                    recurse: bool = True, max_results: int = 200) -> list:
        """Find files by name pattern under a directory."""
        rec = "-Recurse " if recurse else ""
        body = (
            f"$result=@(Get-ChildItem -LiteralPath {ps.ps_string(path)} -Filter {ps.ps_string(pattern)} "
            f"{rec}-File -ErrorAction SilentlyContinue|Select-Object -First {int(max_results)}|ForEach-Object{{@{{"
            "path=$_.FullName;size=$_.Length;modified=$_.LastWriteTimeUtc.ToString('o')}})"
        )
        return ps.as_list(ctx.exec_json(body, host=host, timeout=180))

    @mcp.tool
    def file_upload(local_path: str, remote_path: str, host: Optional[str] = None,
                    max_mb: Optional[float] = None, force: bool = False,
                    channel: str = "auto", compress: bool = True,
                    safe_transfer: bool = False, encoding: str = "xor", key: str = "",
                    decode: bool = True, cleanup_encoded: bool = True,
                    execute: bool = False, args: str = "", cwd: str = "",
                    wait: bool = True, cleanup_decoded: bool = False,
                    elevated: bool = False, as_user: bool = False,
                    session_id: Optional[int] = None, timeout: int = 900,
                    resume: bool = True, http_bind: Optional[str] = None,
                    http_port: Optional[int] = None, http_host: Optional[str] = None,
                    allow_firewall: bool = False, cleanup_partial: bool = False,
                    mcp_ctx: Context | None = None) -> dict:
        """Upload a local file to a box with SHA-256 verification. channel: auto|smb|sftp|local|http|chunked (http = one-shot token-auth controller pull with Range/gzip; http_bind/http_port/http_host/allow_firewall; WINRDP_HTTP_AUTO_MB auto-selects it). max_mb/force set the size guard. resume=True (default) resumes interrupted chunked uploads; resume=False cleans chunked state before upload and on failure; cleanup_partial=True removes temp/state on failure. safe_transfer=True encodes (encoding xor|base64|gzip|gzip+xor; key hex), uploads opaque .enc, then atomically decodes+verifies when decode=True; execute/args/cwd/wait/cleanup_decoded run it (elevated/as_user/session_id). Returns bytes, channel, sha256, verified, plus channel/encoding/exec stats."""
        V.enum(channel, {"auto", "smb", "sftp", "local", "http", "chunked"}, "channel")
        if not os.path.isfile(local_path):
            return {"ok": False, "error": f"not a file: {local_path}"}
        total = os.path.getsize(local_path)
        t = ctx.transport_for(host)
        fast_kind = None if channel in ("chunked", "http") else t.file_channel()
        if channel in ("smb", "sftp", "local") and fast_kind != channel:
            return {"ok": False, "error": (f"channel '{channel}' is not available for this host "
                                           f"(detected: {fast_kind or 'chunked WinRM fallback'})")}
        if channel == "http":
            limit_channel = "http"
        elif channel == "chunked":
            limit_channel = None
        else:
            limit_channel = fast_kind
        limit_mb = _size_limit_mb(limit_channel, max_mb)
        if limit_mb > 0 and total > limit_mb * MB and not force:
            return _too_big(
                os.path.basename(local_path), total, limit_channel, limit_mb,
                "raise max_mb=<N>, pass force=True, use channel='http' for large files over "
                "a slow link, or call download_file(url, dest) so the box fetches it itself",
                {"local_path": local_path},
            )

        p = Progress(mcp_ctx, total)
        p.report(0, f"uploading {os.path.basename(local_path)} ({total / MB:.1f} MB via "
                    f"{channel if channel != 'auto' else (fast_kind or 'chunked')})")
        with open(local_path, "rb") as f:
            data = f.read()
        sha = hashlib.sha256(data).hexdigest()
        started = time.time()

        if safe_transfer:
            if decode and getattr(t, "is_posix", lambda: False)():
                return {"ok": False, "error": "safe_transfer decode/execute is Windows/PowerShell "
                                              "only; use decode=False on POSIX"}
            enc_bytes, meta = transfer.encode_payload(data, encoding, key)
            target = remote_path + ".enc" if decode else remote_path
            try:
                if channel == "http":
                    fd, enc_path = tempfile.mkstemp(prefix="winrdp_enc_", suffix=".bin")
                    os.close(fd)
                    try:
                        with open(enc_path, "wb") as f:
                            f.write(enc_bytes)
                        up = _http_upload(ctx, host, t, enc_path, target, enc_bytes,
                                          hashlib.sha256(enc_bytes).hexdigest(),
                                          compress=False, timeout=timeout, resume=resume,
                                          http_bind=http_bind, http_port=http_port,
                                          http_host=http_host, allow_firewall=allow_firewall)
                    finally:
                        try:
                            os.remove(enc_path)
                        except OSError:
                            pass
                else:
                    def up_progress(done, tot):
                        p.report(int(done / max(tot, 1) * total),
                                 f"uploading encoded {done}/{tot} bytes", total=total)
                    if not resume:
                        t.discard_upload_state(target, timeout=min(timeout, 60))
                    try:
                        if channel == "chunked":
                            t.upload_chunked(enc_bytes, target, timeout=timeout,
                                             progress=up_progress)
                        else:
                            t.upload(enc_bytes, target, timeout=timeout, progress=up_progress)
                    except Exception:
                        if cleanup_partial or not resume:
                            t.discard_upload_state(target, timeout=min(timeout, 60))
                        raise
                    up = {"ok": True, "channel": fast_kind if channel == "auto" else channel}
            except Exception as e:  # noqa: BLE001
                return {"ok": False,
                        "error": log.redact(f"safe_transfer upload failed: {type(e).__name__}: {str(e)[:1000]}"),
                        "local_path": local_path}
            if isinstance(up, dict) and not up.get("ok"):
                return up
            secs = max(time.time() - started, 0.001)
            if not decode:
                p.report(total, "encoded upload complete")
                return {"ok": True, "remote_path": target, "bytes": total,
                        "encoded_bytes": len(enc_bytes), "safe_transfer": True,
                        "decoded": False, "encoding": meta["encoding"], "key": meta["key"],
                        "sha256": meta["sha256"], "channel": up.get("channel") or "chunked",
                        "seconds": round(secs, 1),
                        "mbps": round(total / MB / secs, 2),
                        "note": "encoded file written; decode on the box with the returned "
                                "encoding/key or write_encoded"}
            dec = _decode_remote(ctx, host, target, remote_path, encoding=meta["encoding"],
                                 key=meta["key"], expected_sha256=meta["sha256"],
                                 cleanup_encoded=cleanup_encoded, timeout=timeout)
            if not isinstance(dec, dict) or "error" in dec:
                return {"ok": False, "error": (dec or {}).get("error", "decode failed")
                        if isinstance(dec, dict) else "decode failed", "decoded": False}
            p.report(total, "safe upload complete")
            out = {"ok": True, "remote_path": remote_path, "bytes": total,
                   "encoded_bytes": len(enc_bytes), "safe_transfer": True, "decoded": True,
                   "encoding": meta["encoding"], "key": meta["key"],
                   "sha256": meta["sha256"], "verified": True,
                   "channel": up.get("channel") or "chunked",
                   "seconds": round(secs, 1),
                   "mbps": round(total / MB / secs, 2)}
            if execute:
                ex = _execute_remote(ctx, host, remote_path, args=args, cwd=cwd, wait=wait,
                                     elevated=elevated, as_user=as_user, session_id=session_id,
                                     timeout=timeout)
                out["exec"] = ex
                if cleanup_decoded and wait:
                    try:
                        t.run_ps(f"Remove-Item -LiteralPath {ps.ps_string(remote_path)} -Force "
                                 "-ErrorAction SilentlyContinue", timeout=30)
                        out["decoded_cleaned"] = True
                    except Exception:  # noqa: BLE001
                        out["decoded_cleaned"] = False
            return out

        # ---- normal (raw) upload -------------------------------------------------
        actual_channel = fast_kind
        if channel == "http":
            up = _http_upload(ctx, host, t, local_path, remote_path, data, sha,
                              compress=compress, timeout=timeout, resume=resume,
                              http_bind=http_bind, http_port=http_port,
                              http_host=http_host, allow_firewall=allow_firewall,
                              progress=lambda done, tot: p.report(
                                  0 if done == 0 else total,
                                  f"HTTP transfer {done}/{tot} bytes", total=total))
            if isinstance(up, dict) and up.get("ok"):
                p.report(total, "upload complete")
                return up
            return up if isinstance(up, dict) else {"ok": False, "error": "HTTP transfer failed"}
        auto_http_mb = config.env_float("WINRDP_HTTP_AUTO_MB", 0.0)
        if (channel == "auto" and fast_kind is None and auto_http_mb > 0
                and total >= auto_http_mb * MB):
            up = _http_upload(ctx, host, t, local_path, remote_path, data, sha,
                              compress=compress, timeout=timeout, resume=resume,
                              http_bind=http_bind, http_port=http_port,
                              http_host=http_host, allow_firewall=allow_firewall)
            if isinstance(up, dict) and up.get("ok"):
                p.report(total, "upload complete")
                return up
        if not resume:
            try:
                t.discard_upload_state(remote_path, timeout=min(timeout, 60))
            except Exception:  # noqa: BLE001
                pass
        try:
            if channel == "chunked":
                t.upload_chunked(
                    data, remote_path, timeout=timeout,
                    progress=lambda done, tot: p.report(
                        done, f"uploaded {done}/{tot} bytes", total=tot))
                actual_channel = None
            else:
                t.upload(
                    data, remote_path, timeout=timeout,
                    progress=lambda done, tot: p.report(
                        done, f"uploaded {done}/{tot} bytes", total=tot))
        except Exception:
            if cleanup_partial or not resume:
                try:
                    t.discard_upload_state(remote_path, timeout=min(timeout, 60))
                except Exception:  # noqa: BLE001
                    pass
            raise
        secs = max(time.time() - started, 0.001)
        # Read the file back on the box: a one-shot channel can lie (a truncated SMB/SFTP
        # write) and Defender can quarantine the file right after it lands. "ok" must mean
        # the bytes are there.
        p.report(total, "verifying remote SHA-256")
        remote_sha = _remote_sha256(t, remote_path)
        if remote_sha != sha.upper():
            return {"ok": False, "remote_path": remote_path, "bytes": total,
                    "channel": actual_channel or "chunked", "sha256": sha,
                    "remote_sha256": remote_sha or None,
                    "error": ("upload verification failed: remote SHA-256 does not match "
                              "(partial write, or the file was removed/quarantined)")}
        p.report(total, "upload complete")
        out = {"ok": True, "remote_path": remote_path, "bytes": total,
               "channel": actual_channel or "chunked", "seconds": round(secs, 1),
               "mbps": round(total / MB / secs, 2), "sha256": sha, "verified": True}
        if execute:
            out["exec"] = _execute_remote(ctx, host, remote_path, args=args, cwd=cwd,
                                          wait=wait, elevated=elevated, as_user=as_user,
                                          session_id=session_id, timeout=timeout)
        return out

    @mcp.tool
    def write_encoded(path: str, content: str = "", content_base64: str = "",
                      host: Optional[str] = None, encoding: str = "xor", key: str = "",
                      decode: bool = True, encoded_path: Optional[str] = None,
                      expected_sha256: str = "", execute: bool = False, args: str = "",
                      cwd: str = "", wait: bool = True, cleanup_decoded: bool = False,
                      cleanup_encoded: bool = True, elevated: bool = False,
                      as_user: bool = False, session_id: Optional[int] = None,
                      timeout: int = 300) -> dict:
        """Write encoded bytes to a box, then optionally atomically decode+verify+run (for samples Defender may quarantine). Input content (text) or content_base64 (binary); encoding xor|base64|gzip|gzip+xor|none with optional hex key. Blob goes to encoded_path (default path+'.enc' when decoding). decode=True verifies SHA-256 before moving to path; execute/args/cwd/wait/cleanup_decoded run it (elevated/as_user/session_id); cleanup_encoded removes the blob. Returns path, sha256, encoding, key, verified, exec."""
        if content_base64 and content:
            return {"ok": False, "error": "provide either content or content_base64, not both"}
        if content_base64:
            try:
                data = base64.b64decode(content_base64, validate=True)
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": f"invalid content_base64: {e}"}
        else:
            data = content.encode("utf-8")
        sha = hashlib.sha256(data).hexdigest()
        want = (expected_sha256 or "").strip().lower()
        if want and want != sha:
            return {"ok": False, "error": f"expected_sha256 mismatch: local file is {sha}",
                    "sha256": sha}
        t = ctx.transport_for(host)
        if decode and getattr(t, "is_posix", lambda: False)():
            return {"ok": False, "error": "write_encoded decode/execute is Windows/PowerShell "
                                          "only; use decode=False on POSIX"}
        try:
            enc_bytes, meta = transfer.encode_payload(data, encoding, key)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        target = encoded_path or (path + ".enc" if decode else path)
        try:
            t.upload(enc_bytes, target, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": log.redact(f"upload encoded blob failed: {type(e).__name__}: {str(e)[:1000]}")}
        out: dict = {
            "ok": True, "path": target, "bytes": len(data), "encoded_bytes": len(enc_bytes),
            "encoding": meta["encoding"], "key": meta["key"], "sha256": sha,
            "encoded_sha256": hashlib.sha256(enc_bytes).hexdigest(), "decoded": False,
        }
        if not decode:
            out["note"] = "encoded blob written only (decode=False); no decoded file created"
            return out
        dec = _decode_remote(ctx, host, target, path, encoding=meta["encoding"],
                             key=meta["key"], expected_sha256=sha,
                             cleanup_encoded=cleanup_encoded, timeout=timeout)
        if not isinstance(dec, dict) or "error" in dec:
            out.update({"ok": False, "decoded": False,
                        "error": (dec or {}).get("error", "decode failed")
                        if isinstance(dec, dict) else "decode failed"})
            return out
        out.update({"ok": True, "path": path, "decoded": True, "verified": True,
                    "remote_sha256": dec.get("sha256"), "decoded_bytes": dec.get("bytes")})
        cleaned = False
        if execute:
            ex = _execute_remote(ctx, host, path, args=args, cwd=cwd, wait=wait,
                                 elevated=elevated, as_user=as_user, session_id=session_id,
                                 timeout=timeout)
            out["exec"] = ex
            if cleanup_decoded and wait:
                cleaned = True
            elif cleanup_decoded and not wait:
                out["note"] = "cleanup_decoded skipped: process still running (wait=False)"
        elif cleanup_decoded:
            cleaned = True
        if cleaned:
            try:
                t.run_ps(f"Remove-Item -LiteralPath {ps.ps_string(path)} -Force "
                         "-ErrorAction SilentlyContinue", timeout=30)
                out["decoded_cleaned"] = True
            except Exception:  # noqa: BLE001
                out["decoded_cleaned"] = False
        return out

    @mcp.tool
    def file_download(remote_path: str, local_path: str, host: Optional[str] = None,
                      timeout: int = 300, expected_sha256: str = "",
                      overwrite: bool = True, resume: bool = True,
                      cleanup_partial: bool = False, max_mb: Optional[float] = None,
                      force: bool = False, mcp_ctx: Context | None = None) -> dict:
        """Download a file from a box to the operator machine atomically (temp then rename), with resumable chunks, SHA-256 verification, size guard and progress. Partial bytes live in ``<local_path>.part`` (+ .part.json identity) and resume across calls when resume=True (a changed remote file or failed resumed hash restarts once from zero); cleanup_partial=True removes them on failure. expected_sha256 mismatch fails without touching an existing destination; overwrite=False refuses replacement. max_mb/force override the channel-based size guard. Returns bytes/local_path/sha256/verified/resumed/channel/throughput stats."""
        if not overwrite and os.path.exists(local_path):
            return {"ok": False, "error": f"local file exists: {local_path}"}
        t = ctx.transport_for(host)
        prog = Progress(mcp_ctx)
        started = time.time()
        try:
            st = t.remote_stat(remote_path, timeout=min(timeout, 120))
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": log.redact(f"stat remote file failed: {type(e).__name__}: {str(e)[:1000]}")}
        total = int(st.get("size", 0))
        channel = t.file_channel()
        limit_mb = _size_limit_mb(channel, max_mb)
        if limit_mb > 0 and total > limit_mb * MB and not force:
            return _too_big(
                os.path.basename(remote_path), total, channel, limit_mb,
                "raise max_mb=<N>, pass force=True to download it anyway, or split/filter "
                "the file on the box first",
                {"remote_path": remote_path, "local_path": local_path},
            )
        try:
            meta = t.download_to_file(
                remote_path, local_path, timeout=timeout, expected_sha256=expected_sha256,
                resume=resume, cleanup_partial=cleanup_partial,
                max_bytes=int(limit_mb * MB) if limit_mb > 0 and not force else 0,
                progress=lambda done, tot: prog.report(
                    done, f"downloaded {done}/{tot} bytes", total=tot),
            )
        except DownloadVerificationError as e:
            return {"ok": False, "error": log.redact(str(e)), "bytes": e.bytes,
                    "sha256": e.sha256, "expected_sha256": e.expected}
        except TransportError as e:
            out = {"ok": False, "error": log.redact(str(e))}
            part = local_path + ".part"
            if os.path.exists(part):
                out["partial_path"] = part
                out["partial_bytes"] = os.path.getsize(part)
                out["hint"] = "re-run file_download with resume=True to continue, or cleanup_partial=True to discard"
            return out
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": log.redact(f"download failed: {type(e).__name__}: {str(e)[:1000]}")}
        secs = max(time.time() - started, 0.001)
        nbytes = int(meta.get("bytes", total))
        return {"ok": True, "local_path": local_path, "bytes": nbytes,
                "sha256": meta.get("sha256", ""), "verified": True,
                "resumed": bool(meta.get("resumed")),
                "resumed_from": int(meta.get("resumed_from", 0)),
                "attempts": int(meta.get("attempts", 1)),
                "channel": meta.get("channel") or channel or "chunked",
                "seconds": round(secs, 1), "mbps": round(nbytes / MB / secs, 2)}

    @mcp.tool
    def file_delete(path: str, host: Optional[str] = None, recurse: bool = False,
                    missing_ok: bool = False, cleanup_partial: bool = False) -> dict:
        """Delete a file or directory. cleanup_partial also removes chunked upload remnants."""
        cleanup = (
            "foreach($suffix in '.gz.b64','.gz.state','.upload.tmp'){"
            "[IO.File]::Delete($p+$suffix)};"
            if cleanup_partial else ""
        )
        rec = "-Recurse " if recurse else ""
        body = (
            f"$p={ps.ps_string(path)};{cleanup}"
            + ("if(-not(Test-Path -LiteralPath $p)){$result=@{deleted=$false;path=$p}}else{"
               if missing_ok else "")
            + f"Remove-Item -LiteralPath $p {rec}-Force -ErrorAction Stop;"
            "$result=@{deleted=$true;path=$p}" + ("}" if missing_ok else "")
        )
        return ctx.exec_json(body, host=host)

    @mcp.tool
    def make_dir(path: str, host: Optional[str] = None) -> dict:
        """Create a directory (and parents) on a box."""
        body = (
            f"New-Item -ItemType Directory -Path {ps.ps_string(path)} -Force|Out-Null;"
            "$result=@{created=$true;path=" + ps.ps_string(path) + "}"
        )
        return ctx.exec_json(body, host=host)

    @mcp.tool
    def file_copy(source: str, dest: str, host: Optional[str] = None, recurse: bool = True) -> dict:
        """Copy a file or directory on a box (server-side, no round-trip through operator)."""
        rec = "-Recurse " if recurse else ""
        body = (
            f"Copy-Item -LiteralPath {ps.ps_string(source)} -Destination {ps.ps_string(dest)} {rec}-Force;"
            "$result=@{ok=$true;dest=" + ps.ps_string(dest) + "}"
        )
        return ctx.exec_json(body, host=host, timeout=300)

    @mcp.tool
    def file_move(source: str, dest: str, host: Optional[str] = None) -> dict:
        """Move or rename a file/directory on a box."""
        body = (
            f"Move-Item -LiteralPath {ps.ps_string(source)} -Destination {ps.ps_string(dest)} -Force;"
            "$result=@{ok=$true;dest=" + ps.ps_string(dest) + "}"
        )
        return ctx.exec_json(body, host=host, timeout=300)

    @mcp.tool
    def file_hash(path: str, host: Optional[str] = None, algorithm: str = "SHA256") -> dict:
        """Compute a file hash on a box. algorithm: SHA256|SHA1|MD5|SHA384|SHA512."""
        V.enum(algorithm, {"SHA256", "SHA1", "MD5", "SHA384", "SHA512"}, "algorithm")
        body = (
            f"$h=Get-FileHash -LiteralPath {ps.ps_string(path)} -Algorithm {algorithm};"
            "$result=@{path=$h.Path;algorithm=$h.Algorithm;hash=$h.Hash}"
        )
        return ctx.exec_json(body, host=host, timeout=180)

    @mcp.tool
    def zip_path(source: str, dest_zip: str, host: Optional[str] = None) -> dict:
        """Compress a file/folder into a .zip on a box."""
        body = (
            f"Compress-Archive -Path {ps.ps_string(source)} -DestinationPath {ps.ps_string(dest_zip)} -Force;"
            "$result=@{ok=$true;zip=" + ps.ps_string(dest_zip) + "}"
        )
        return ctx.exec_json(body, host=host, timeout=600)

    @mcp.tool
    def unzip_path(source_zip: str, dest_dir: str, host: Optional[str] = None) -> dict:
        """Extract a .zip archive on a box."""
        body = (
            f"Expand-Archive -Path {ps.ps_string(source_zip)} -DestinationPath {ps.ps_string(dest_dir)} -Force;"
            "$result=@{ok=$true;dest=" + ps.ps_string(dest_dir) + "}"
        )
        return ctx.exec_json(body, host=host, timeout=600)

    @mcp.tool
    def get_acl(path: str, host: Optional[str] = None) -> dict:
        """Read the owner and access rules (ACL) of a file/folder/registry path."""
        body = (
            f"$a=Get-Acl -LiteralPath {ps.ps_string(path)};"
            "$result=@{owner=$a.Owner;access=@($a.Access|ForEach-Object{@{"
            "identity=$_.IdentityReference.Value;rights=$_.FileSystemRights.ToString();"
            "type=$_.AccessControlType.ToString();inherited=$_.IsInherited}})}"
        )
        return ctx.exec_json(body, host=host)

    @mcp.tool
    def grant_acl(path: str, principal: str, rights: str = "FullControl",
                  host: Optional[str] = None, recurse: bool = False) -> ExecResult:
        """Grant a principal rights on a path via icacls. rights: F|M|RX|R|W or a word like
        FullControl->F. Runs elevated. Use take_own first if access is denied."""
        rmap = {"fullcontrol": "F", "modify": "M", "read": "R", "readexecute": "RX", "write": "W"}
        g = rmap.get(rights.lower().replace(" ", ""), rights)
        rec = "/T " if recurse else ""
        r = ctx.exec_ps(
            f"icacls {ps.ps_string(path)} /grant {ps.ps_string(principal + ':' + g)} {rec}/C",
            host=host, elevated=True, timeout=300,
        )
        return {"stdout": r.stdout, "stderr": r.stderr, "rc": r.rc}

    @mcp.tool
    def take_own(path: str, host: Optional[str] = None, recurse: bool = False) -> ExecResult:
        """Take ownership of a file/folder via takeown (needed before changing a locked
        ACL). Runs elevated."""
        rec = "/R /D Y " if recurse else ""
        r = ctx.exec_ps(f"takeown /F {ps.ps_string(path)} {rec}/A", host=host, elevated=True, timeout=300)
        return {"stdout": r.stdout, "stderr": r.stderr, "rc": r.rc}

    def _fetch_url(ctx, host, url: str, dest: str, timeout: int, expected_sha256: str,
                   expected_size: int, resume: bool, headers: Optional[dict],
                   max_redirects: int, progress=None) -> dict:
        t = ctx.transport_for(host)
        body = transfer.http_pull_ps_body(
            url, dest, expected_sha256=expected_sha256, expected_size=expected_size,
            gzip_encoded=False, resume=resume, timeout=timeout, headers=headers,
            max_redirects=max_redirects)
        body += (";$fi=Get-Item -LiteralPath $dp;"
                 "$result=@{path=$fi.FullName;bytes=$__http_bytes;sha256=$__http_sha;"
                 "status=$__http_status;final_url=$__http_final_url;resumed=$__http_resumed;"
                 "downloaded_bytes=$__http_downloaded_bytes}")
        started = time.time()
        if getattr(t, "name", "") == "local":
            r = t.run_ps(ps.wrap_json(body), timeout=max(int(timeout), 60) + 30)
        else:
            r = ctx.run_long(ps.wrap_json(body), host=host, timeout=timeout,
                             progress=progress)
        data = ps.parse_json(r.stdout)
        secs = max(time.time() - started, 0.001)
        if isinstance(data, dict) and "error" in data and "bytes" not in data:
            raise RuntimeError(f"download failed: {data['error']}")
        if isinstance(data, dict):
            data.setdefault("ok", True)
            data.setdefault("verified", bool(expected_sha256))
            data["seconds"] = round(secs, 1)
            data["mbps"] = round(int(data.get("bytes") or 0) / MB / secs, 2)
            data["resumed"] = bool(data.get("resumed"))
        return data

    @mcp.tool
    def download_file(url: str, dest: str, host: Optional[str] = None, timeout: int = 600,
                      expected_sha256: str = "", expected_size: int = 0,
                      resume: bool = True, headers: Optional[dict] = None,
                      max_redirects: int = 8,
                      mcp_ctx: Context | None = None) -> dict:
        """Download a URL on the box itself into dest, run as a detached polled SYSTEM task so large/slow transfers survive WinRM limits. Follows redirects (max_redirects), TLS 1.2/1.3, resumes .part when resume=True, verifies expected_sha256/expected_size before moving into place. Returns path, bytes, sha256, verified, resumed, final_url, timing."""
        p = Progress(mcp_ctx, 100)
        p.report(5, f"downloading {url} on the box")
        data = _fetch_url(ctx, host, url, dest, timeout, expected_sha256, expected_size,
                          resume, headers, max_redirects, p.heartbeat("downloading"))
        p.report(100, "download complete")
        return data

    @mcp.tool
    def fetch_url_to_file(url: str, path: str, host: Optional[str] = None,
                          timeout: int = 600, expected_sha256: str = "",
                          expected_size: int = 0, resume: bool = True,
                          headers: Optional[dict] = None, max_redirects: int = 8,
                          mcp_ctx: Context | None = None) -> dict:
        """Alias of download_file(url, path) with hash/size verification and resume.

        Fetches `url` on the box itself (not locally) to `path`, following redirects and
        verifying the SHA-256/size before atomically moving the file into place.
        """
        return download_file(url, path, host=host, timeout=timeout,
                             expected_sha256=expected_sha256, expected_size=expected_size,
                             resume=resume, headers=headers, max_redirects=max_redirects,
                             mcp_ctx=mcp_ctx)

    @mcp.tool
    def tail_file(path: str, host: Optional[str] = None, lines: int = 50,
                  max_bytes: int = 20000) -> dict:
        """Return the last N lines of a text file on a box (snapshot).

        max_bytes caps the returned text (keeping the most recent bytes) so a detached job's
        log full of a progress bar or stray binary output can't blow up the token budget.
        Returns {path, lines, truncated}."""
        # Cast each line to a plain [string]: Get-Content decorates its output strings with
        # NoteProperties (PSPath/PSDrive/Provider/...) that ConvertTo-Json would otherwise
        # expand into megabytes of provider/assembly metadata. Then cap the joined text to
        # the last max_bytes characters BEFORE returning, so the cap happens on the box.
        body = (
            f"$t=@(Get-Content -LiteralPath {ps.ps_string(path)} -Tail {int(lines)} -ErrorAction Stop|"
            "ForEach-Object{[string]$_});"
            f"$j=($t -join \"`n\");$max={int(max_bytes)};$tr=$false;"
            "if($j.Length -gt $max){$j=$j.Substring($j.Length-$max);$tr=$true};"
            "$result=@{path=" + ps.ps_string(path) + ";lines=@($j -split \"`n\");truncated=$tr}"
        )
        return ctx.exec_json(body, host=host, timeout=120)

    @mcp.tool
    def edit_file(path: str, find: str, replace: str, host: Optional[str] = None,
                  regex: bool = False, count_only: bool = False) -> dict:
        """Find/replace inside a text file on a box (literal by default, or `regex`).
        Returns the number of replacements; set count_only to preview without writing."""
        if regex:
            match = f"([regex]::Matches($c,{ps.ps_string(find)})).Count"
            new = f"[regex]::Replace($c,{ps.ps_string(find)},{ps.ps_string(replace)})"
        else:
            match = f"(($c.Length-$c.Replace({ps.ps_string(find)},'').Length)/[Math]::Max(1,{ps.ps_string(find)}.Length))"
            new = f"$c.Replace({ps.ps_string(find)},{ps.ps_string(replace)})"
        write = "" if count_only else (
            f"[IO.File]::WriteAllText({ps.ps_string(path)},$n,[Text.UTF8Encoding]::new($false));")
        body = (
            f"$c=[IO.File]::ReadAllText({ps.ps_string(path)});$cnt=[int]({match});$n={new};"
            + write +
            "$result=@{path=" + ps.ps_string(path) + ";replacements=$cnt;written=" +
            ("$false" if count_only else "$true") + "}"
        )
        return ctx.exec_json(body, host=host, timeout=120)

    @mcp.tool
    def sync_folder(local_path: str, remote_path: str, host: Optional[str] = None,
                    mirror: bool = False, exclude: Optional[list[str]] = None,
                    max_mb: Optional[float] = None, force: bool = False,
                    dry_run: bool = False, timeout: int = 900,
                    safe_transfer: bool = False, encoding: str = "xor", key: str = "",
                    verify: bool = True, delta: bool = False,
                    mcp_ctx: Context | None = None) -> dict:
        """Mirror a local folder to a box: scan -> zip -> upload -> expand. exclude globs match basenames or relative paths (trailing / = directories); size guard max_mb/force refuses and reports heaviest entries; dry_run=True returns only the manifest; mirror=True wipes the destination (with delta=True deletes only files missing locally); verify=True checks the archive SHA-256; safe_transfer=True uploads an encoded archive (encoding/key); delta=True compares remote size+mtime manifest and SHA-256 of same-size files, zipping/uploading only new or changed files and reporting unchanged/changed/deleted counts. Returns counts, compression, channel, sha256 and phase timings."""
        if not os.path.isdir(local_path):
            return {"ok": False, "error": f"not a directory: {local_path}"}
        prog = Progress(mcp_ctx, 100)
        prog.report(2, f"scanning {local_path}")
        scan = localscan.scan(local_path, exclude)
        t = ctx.transport_for(host)
        channel = t.file_channel()
        limit_mb = _size_limit_mb(channel, max_mb)
        manifest = scan.manifest()

        if dry_run:
            return {
                "ok": True, "dry_run": True, "source": scan.root, "dest": remote_path,
                "channel": channel or "chunked", "limit_mb": limit_mb,
                "estimated_seconds": round(transfer_eta_seconds(scan.total_bytes, channel), 1),
                "within_limit": limit_mb <= 0 or scan.total_bytes <= limit_mb * MB,
                "excludes_applied": list(exclude or []),
                **manifest,
            }
        if limit_mb > 0 and scan.total_bytes > limit_mb * MB and not force:
            return _too_big(
                f"{local_path} ({scan.file_count} files)", scan.total_bytes, channel, limit_mb,
                "narrow it with exclude=[...] (see largest_entries / largest_files below), "
                "raise max_mb=<N>, or pass force=True to send it anyway; "
                "dry_run=True re-measures without transferring",
                {"source": scan.root, "dest": remote_path, **manifest},
            )
        if not scan.files:
            return {"ok": False, "error": f"nothing to sync: every file under {local_path} "
                                          f"was excluded", **manifest}

        files_to_send = list(scan.files)
        delta_info: Optional[dict] = None
        deleted_rels: list[str] = []
        if delta:
            prog.report(3, "comparing remote tree (delta)")
            remote_tree = _remote_tree_manifest(ctx, host, t, remote_path, timeout=timeout)
            local_rels = {e.rel_path for e in scan.files}
            changed: list = []
            same_size: list = []
            for e in scan.files:
                r = remote_tree.get(e.rel_path)
                if not r or int(r.get("size", -1)) != e.size:
                    changed.append(e)
                else:
                    same_size.append(e)
            changed_rels = {e.rel_path for e in changed}
            remote_hashes = _remote_hashes(
                ctx, host, t, remote_path, [e.rel_path for e in same_size], timeout=timeout)
            unchanged = 0
            for e in same_size:
                lh = _local_sha256(e.abs_path)
                rh = remote_hashes.get(e.rel_path, "")
                if lh and rh and lh.lower() == rh.lower():
                    unchanged += 1
                else:
                    changed_rels.add(e.rel_path)
            files_to_send = [e for e in scan.files if e.rel_path in changed_rels]
            if mirror:
                deleted_rels = sorted(rel for rel in remote_tree if rel not in local_rels)
            delta_info = {
                "enabled": True, "unchanged": unchanged,
                "changed": len(files_to_send), "deleted": len(deleted_rels),
                "scanned": scan.file_count, "remote_files": len(remote_tree),
            }
            if not files_to_send:
                deleted_done = 0
                if mirror and deleted_rels:
                    deleted_done = _remote_delete_rel_files(
                        ctx, host, t, remote_path, deleted_rels, timeout=timeout)
                    delta_info["deleted"] = deleted_done
                prog.report(100, "delta sync complete")
                return {
                    "ok": True, "dest": remote_path, "source": scan.root,
                    "files_sent": 0, "bytes_local": 0, "bytes_zip": 0,
                    "compression": 0.0, "sha256": "", "verified": True,
                    "safe_transfer": bool(safe_transfer), "delta": delta_info,
                    "channel": channel or "chunked",
                    "seconds": {"zip": 0.0, "upload": 0.0, "expand": 0.0},
                    "upload_mbps": 0.0,
                }

        send_scan = scan
        if delta:
            send_scan = localscan.Scan(
                root=scan.root, files=files_to_send, empty_dirs=list(scan.empty_dirs),
                total_bytes=sum(e.size for e in files_to_send),
                excluded_files=scan.excluded_files, excluded_bytes=scan.excluded_bytes,
                excluded_dirs=list(scan.excluded_dirs), unreadable=list(scan.unreadable))

        # mkstemp creates an unpredictable owner-only file (mode 0600 on POSIX) — no temp-dir
        # name/symlink race, and other local users can't read the archive while it's built.
        fd, zip_path = tempfile.mkstemp(prefix="winrdp_sync_", suffix=".zip")
        os.close(fd)
        try:
            prog.report(5, f"zipping {send_scan.file_count} files ({send_scan.total_mb} MB)")
            t0 = time.time()
            zip_bytes = localscan.build_zip(
                send_scan, zip_path,
                progress=lambda done, tot: prog.report(5 + int(done / max(tot, 1) * 30),
                                                       f"zipping {done}/{tot} bytes"))
            zip_secs = time.time() - t0
            with open(zip_path, "rb") as f:
                data = f.read()
            rid = binascii.hexlify(os.urandom(4)).decode()
            remote_zip = f"{REMOTE_TMP}\\sync_{rid}.zip"
            zip_sha = hashlib.sha256(data).hexdigest()
            prog.report(35, f"uploading archive ({zip_bytes / MB:.1f} MB via {channel or 'chunked'})")
            t0 = time.time()
            dec_prelude = ""
            if safe_transfer:
                if getattr(t, "is_posix", lambda: False)():
                    return {"ok": False, "error": "safe_transfer decode needs Windows PowerShell"}
                enc_zip, zmeta = transfer.encode_payload(data, encoding, key)
                remote_enc = remote_zip + ".enc"
                t.upload(enc_zip, remote_enc, timeout=timeout,
                         progress=lambda done, tot: prog.report(35 + int(done / max(tot, 1) * 55),
                                                                f"uploading encoded archive {done}/{tot} bytes"))
                dec_prelude = transfer.decode_ps_body(
                    remote_enc, remote_zip, encoding=zmeta["encoding"], key=zmeta["key"],
                    expected_sha256=zip_sha, cleanup_encoded=True) + ";"
            else:
                t.upload(data, remote_zip, timeout=timeout,
                         progress=lambda done, tot: prog.report(35 + int(done / max(tot, 1) * 55),
                                                                f"uploading archive {done}/{tot} bytes"))
            up_secs = time.time() - t0
            prog.report(90, "expanding on the box")
            t0 = time.time()
            clear = (f"if(Test-Path {ps.ps_string(remote_path)}){{Remove-Item -LiteralPath {ps.ps_string(remote_path)} "
                     "-Recurse -Force}};") if (mirror and not delta) else ""
            check = ""
            if verify and not safe_transfer:
                check = (f"$__h=(Get-FileHash -LiteralPath {ps.ps_string(remote_zip)} -Algorithm SHA256).Hash.ToUpper();"
                         f"if($__h -ne {ps.ps_string(zip_sha.upper())}){{"
                         "Remove-Item -LiteralPath " + ps.ps_string(remote_zip) +
                         " -Force -ErrorAction SilentlyContinue;"
                         "throw \"archive SHA-256 mismatch: got $__h\"};")
            body = (
                dec_prelude + check + clear +
                f"New-Item -ItemType Directory -Path {ps.ps_string(remote_path)} -Force|Out-Null;"
                f"Expand-Archive -Path {ps.ps_string(remote_zip)} -DestinationPath {ps.ps_string(remote_path)} -Force;"
                f"Remove-Item -LiteralPath {ps.ps_string(remote_zip)} -Force;"
                f"$n=@(Get-ChildItem -LiteralPath {ps.ps_string(remote_path)} -Recurse -File).Count;"
                "$result=@{dest=" + ps.ps_string(remote_path) + ";files=$n;mirror=" +
                ("$true" if mirror else "$false") + "}"
            )
            out = ctx.exec_json(body, host=host, timeout=timeout)
            expand_secs = time.time() - t0
            if delta and mirror and deleted_rels:
                deleted_done = _remote_delete_rel_files(
                    ctx, host, t, remote_path, deleted_rels, timeout=timeout)
                if delta_info is not None:
                    delta_info["deleted"] = deleted_done
            prog.report(100, "sync complete")
            if not isinstance(out, dict):
                out = {"dest": remote_path, "raw": out}
            out.update({
                "ok": True,
                "safe_transfer": bool(safe_transfer),
                "verified": bool(verify or safe_transfer),
                "sha256": zip_sha,
                "source": scan.root,
                "files_sent": send_scan.file_count,
                "bytes_local": send_scan.total_bytes,
                "bytes_zip": zip_bytes,
                "compression": round(zip_bytes / max(send_scan.total_bytes, 1), 3),
                "channel": channel or "chunked",
                "seconds": {"zip": round(zip_secs, 1), "upload": round(up_secs, 1),
                            "expand": round(expand_secs, 1)},
                "upload_mbps": round(zip_bytes / MB / max(up_secs, 0.001), 2),
            })
            if delta_info is not None:
                out["delta"] = delta_info
            if scan.excluded_files or scan.excluded_dirs:
                out["excluded"] = manifest["excluded"]
            unreadable = (list(scan.unreadable) + [u for u in send_scan.unreadable
                                                   if u not in scan.unreadable])
            if unreadable:
                out["unreadable"] = unreadable[:10]
            return out
        finally:
            try:
                os.remove(zip_path)
            except OSError:
                pass

    @mcp.tool
    def transfer_between_hosts(src_host: str, src_path: str, dst_host: str, dst_path: str,
                               mcp_ctx: Context | None = None) -> dict:
        """Copy a file from one registered box to another, straight through the controller."""
        prog = Progress(mcp_ctx, 100)
        prog.report(5, f"downloading from {src_host}:{src_path}")
        data = ctx.transport_for(src_host).download(src_path)
        prog.report(50, f"uploading {len(data)} bytes to {dst_host}:{dst_path}")
        ctx.transport_for(dst_host).upload(
            data, dst_path,
            progress=lambda done, tot: prog.report(50 + int(done / max(tot, 1) * 50),
                                                    f"uploading {done}/{tot} bytes"))
        prog.report(100, "transfer complete")
        return {"ok": True, "src": f"{src_host}:{src_path}", "dst": f"{dst_host}:{dst_path}", "bytes": len(data)}
