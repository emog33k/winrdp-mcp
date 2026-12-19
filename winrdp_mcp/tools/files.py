"""File-system tools: list, read, write, search, upload, download, delete, mkdir."""

from __future__ import annotations

import binascii
import hashlib
import os
import shlex
import tempfile
import time
from typing import Optional

from .. import localscan, ps
from ..config import REMOTE_TMP
from ..localscan import MB
from ..models import ExecResult
from ..progress import Context, Progress
from ..transports import transfer_eta_seconds
from . import _validate as V

# Channels that move a file in one shot. Anything else is chunked base64 over WinRM
# (~0.4 MB/s), where a "just upload it" of 50 MB is two minutes of silence — hence the
# much tighter default size guard below.
_FAST_CHANNELS = {"smb", "sftp", "local"}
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
        """Write (or append) content to a file on a box.

        binary=True treats `content` as base64 and writes the decoded bytes (for arbitrary
        binary files); otherwise `content` is UTF-8 text. A non-append write streams the
        bytes over the fast file channel (SMB/SFTP) when available — bypassing the WinRM
        command channel entirely, with no size limit.
        """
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
                    mcp_ctx: Context | None = None) -> dict:
        """Upload a file from the operator machine to a box.

        Uses the fast SMB/SFTP channel when available (one shot); otherwise streams chunked
        base64 over WinRM, which is ~50x slower — a 50 MB file is minutes.

        Because of that, the size is checked BEFORE any bytes move: over the chunked
        fallback anything above 25 MB is refused with the measured size and a time estimate
        rather than blocking in silence; over a fast channel the ceiling is 1 GB. Override
        with `max_mb` (`max_mb=0` disables the check) or `force=True`. For a big file it is
        usually faster to pull it on the box directly with download_file(url).

        Returns {ok, remote_path, bytes, channel, seconds, mbps} — `channel` tells you
        which path it actually took, so a slow upload is explainable afterwards.
        """
        if not os.path.isfile(local_path):
            return {"ok": False, "error": f"not a file: {local_path}"}
        total = os.path.getsize(local_path)
        t = ctx.transport_for(host)
        channel = t.file_channel()
        limit_mb = _size_limit_mb(channel, max_mb)
        if limit_mb > 0 and total > limit_mb * MB and not force:
            return _too_big(
                os.path.basename(local_path), total, channel, limit_mb,
                "raise max_mb=<N>, pass force=True, or (for a large download) call "
                "download_file(url, dest) so the box fetches it itself",
                {"local_path": local_path},
            )

        p = Progress(mcp_ctx, total)
        p.report(0, f"uploading {os.path.basename(local_path)} ({total / MB:.1f} MB via {channel or 'chunked'})")
        with open(local_path, "rb") as f:
            data = f.read()
        sha = hashlib.sha256(data).hexdigest()
        started = time.time()
        t.upload(data, remote_path,
                 progress=lambda done, tot: p.report(done, f"uploaded {done}/{tot} bytes", total=tot))
        secs = max(time.time() - started, 0.001)
        # Read the file back on the box: a one-shot channel can lie (a truncated SMB/SFTP
        # write) and Defender can quarantine the file right after it lands. "ok" must mean
        # the bytes are there.
        vr = (t.run_sh(f"sha256sum {shlex.quote(remote_path)} | cut -d' ' -f1", timeout=60)
              if getattr(t, "is_posix", lambda: False)()
              else t.run_ps(
                  f"(Get-FileHash -LiteralPath {ps.ps_string(remote_path)} -Algorithm SHA256).Hash",
                  timeout=60, idempotent=True))
        remote_sha = (vr.stdout or "").strip().upper()
        if remote_sha != sha.upper():
            return {"ok": False, "remote_path": remote_path, "bytes": total,
                    "channel": channel or "chunked", "sha256": sha,
                    "remote_sha256": remote_sha or None,
                    "error": ("upload verification failed: remote SHA-256 does not match "
                              "(partial write, or the file was removed/quarantined)")}
        p.report(total, "upload complete")
        return {"ok": True, "remote_path": remote_path, "bytes": total,
                "channel": channel or "chunked", "seconds": round(secs, 1),
                "mbps": round(total / MB / secs, 2), "sha256": sha, "verified": True}

    @mcp.tool
    def file_download(remote_path: str, local_path: str, host: Optional[str] = None) -> dict:
        """Download a file from a box to the operator machine."""
        data = ctx.transport_for(host).download(remote_path)
        with open(local_path, "wb") as f:
            f.write(data)
        return {"ok": True, "local_path": local_path, "bytes": len(data)}

    @mcp.tool
    def file_delete(path: str, host: Optional[str] = None, recurse: bool = False) -> dict:
        """Delete a file or directory on a box."""
        rec = "-Recurse " if recurse else ""
        body = (
            f"Remove-Item -LiteralPath {ps.ps_string(path)} {rec}-Force;"
            "$result=@{deleted=$true;path=" + ps.ps_string(path) + "}"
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

    @mcp.tool
    def download_file(url: str, dest: str, host: Optional[str] = None, timeout: int = 600,
                      mcp_ctx: Context | None = None) -> dict:
        """Download a URL directly onto a box (server-side) and save it to `dest`.

        Runs the download in a detached SYSTEM task that is polled with short calls, so it
        SURVIVES a slow/large transfer that would otherwise drop the WinRM session mid-way
        (no single long-held request). TLS 1.2/1.3; tries WebClient, falls back to
        Invoke-WebRequest. Returns {path, bytes, sha256} only once the file is complete.
        """
        p = Progress(mcp_ctx, 100)
        p.report(5, f"downloading {url} on the box")
        body = (
            "try{[Net.ServicePointManager]::SecurityProtocol="
            "[Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13}catch{"
            "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12};"
            f"$u={ps.ps_string(url)};$dest={ps.ps_string(dest)};"
            "$d=Split-Path $dest -Parent;"
            "if($d -and -not(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};"
            "try{(New-Object Net.WebClient).DownloadFile($u,$dest)}"
            "catch{Invoke-WebRequest -Uri $u -OutFile $dest -UseBasicParsing};"
            "$fi=Get-Item -LiteralPath $dest;"
            "$result=@{path=$fi.FullName;bytes=$fi.Length;"
            "sha256=(Get-FileHash -LiteralPath $fi.FullName -Algorithm SHA256).Hash}"
        )
        r = ctx.run_long(ps.wrap_json(body), host=host, timeout=timeout,
                         progress=p.heartbeat("downloading"))
        data = ps.parse_json(r.stdout)
        p.report(100, "download complete")
        if isinstance(data, dict) and "error" in data and "path" not in data:
            raise RuntimeError(f"download failed: {data['error']}")
        return data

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
                    mcp_ctx: Context | None = None) -> dict:
        """Mirror a LOCAL operator folder to a box efficiently (scan → zip → upload → expand).

        The folder is SCANNED FIRST, so nothing moves blind:

        * `exclude` — glob patterns to leave out. A pattern with no `/` matches the basename
          at any depth (`node_modules`, `*.bin`, `.git`); one with `/` matches the path
          relative to the sync root (`presets/**`, `build/out/*.bin`); a trailing `/`
          restricts it to directories. Matching a directory prunes the whole subtree, so a
          good exclude list also makes the scan itself fast.
        * size guard — if what remains is bigger than the ceiling, the call is REFUSED
          before zipping and returns the measured size plus the heaviest directories and
          files, so you can see what to exclude. The ceiling defaults to 1 GB over a fast
          SMB/SFTP channel and 25 MB over the slow chunked-WinRM fallback; set `max_mb`
          explicitly (`max_mb=0` disables it) or pass `force=True`.
        * `dry_run=True` — return exactly that manifest (file count, MB, largest entries,
          what the excludes dropped, estimated transfer time) and transfer nothing.

        `mirror=True` wipes the destination first so it matches the source exactly.
        Returns the destination, the file count, byte/compression figures, the channel used
        and a per-phase timing breakdown (zip / upload / expand).
        """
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

        # mkstemp creates an unpredictable owner-only file (mode 0600 on POSIX) — no temp-dir
        # name/symlink race, and other local users can't read the archive while it's built.
        fd, zip_path = tempfile.mkstemp(prefix="winrdp_sync_", suffix=".zip")
        os.close(fd)
        try:
            prog.report(5, f"zipping {scan.file_count} files ({scan.total_mb} MB)")
            t0 = time.time()
            zip_bytes = localscan.build_zip(
                scan, zip_path,
                progress=lambda done, tot: prog.report(5 + int(done / max(tot, 1) * 30),
                                                       f"zipping {done}/{tot} bytes"))
            zip_secs = time.time() - t0
            with open(zip_path, "rb") as f:
                data = f.read()
            rid = binascii.hexlify(os.urandom(4)).decode()
            remote_zip = f"{REMOTE_TMP}\\sync_{rid}.zip"
            prog.report(35, f"uploading archive ({zip_bytes / MB:.1f} MB via {channel or 'chunked'})")
            t0 = time.time()
            t.upload(data, remote_zip, timeout=timeout,
                     progress=lambda done, tot: prog.report(35 + int(done / max(tot, 1) * 55),
                                                            f"uploading archive {done}/{tot} bytes"))
            up_secs = time.time() - t0
            prog.report(90, "expanding on the box")
            t0 = time.time()
            clear = (f"if(Test-Path {ps.ps_string(remote_path)}){{Remove-Item -LiteralPath {ps.ps_string(remote_path)} "
                     "-Recurse -Force}};") if mirror else ""
            body = (
                clear +
                f"New-Item -ItemType Directory -Path {ps.ps_string(remote_path)} -Force|Out-Null;"
                f"Expand-Archive -Path {ps.ps_string(remote_zip)} -DestinationPath {ps.ps_string(remote_path)} -Force;"
                f"Remove-Item -LiteralPath {ps.ps_string(remote_zip)} -Force;"
                f"$n=@(Get-ChildItem -LiteralPath {ps.ps_string(remote_path)} -Recurse -File).Count;"
                "$result=@{dest=" + ps.ps_string(remote_path) + ";files=$n;mirror=" +
                ("$true" if mirror else "$false") + "}"
            )
            out = ctx.exec_json(body, host=host, timeout=timeout)
            expand_secs = time.time() - t0
            prog.report(100, "sync complete")
            if not isinstance(out, dict):
                out = {"dest": remote_path, "raw": out}
            out.update({
                "ok": True,
                "source": scan.root,
                "files_sent": scan.file_count,
                "bytes_local": scan.total_bytes,
                "bytes_zip": zip_bytes,
                "compression": round(zip_bytes / max(scan.total_bytes, 1), 3),
                "channel": channel or "chunked",
                "seconds": {"zip": round(zip_secs, 1), "upload": round(up_secs, 1),
                            "expand": round(expand_secs, 1)},
                "upload_mbps": round(zip_bytes / MB / max(up_secs, 0.001), 2),
            })
            if scan.excluded_files or scan.excluded_dirs:
                out["excluded"] = manifest["excluded"]
            if scan.unreadable:
                out["unreadable"] = scan.unreadable[:10]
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
