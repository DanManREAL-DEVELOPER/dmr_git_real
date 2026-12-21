#!/usr/bin/env python3
"""
GIT_REAL - drop-in git situational-awareness for humans AND AI agents.

Mission: show the FULL DETAIL + SCOPE of a folder's git state so NO GIT
CONFUSION IS EVER CAUSED AGAIN.

Slogan: "Get real about your repo. Stop fighting agents over dirty trees." (GIT_REAL)

Drop this single file into ANY folder and run:

    python gitreal.py

It will:
  * immediately begin tracking git end-to-end (modified / staged / untracked /
    branches / push state / stashes / ignored)
  * classify every new file as DIRTY until committed
  * compute structural commit/discard summary scores; explicit operation
    decisions are required before treating a snapshot as action evidence
  * write two outputs that auto-refresh:
        .git-real/git-real.html   <- for HUMANS (live dashboard)
        .git-real/git-real.json   <- for AGENTS (Claude Code / Codex read this)
  * serve a read-only live dashboard at http://127.0.0.1:8787

Zero hard dependencies (pure stdlib). If `watchdog` is installed it is used for
instant file events; otherwise GIT_REAL falls back to lightweight polling.

Usage:
    python gitreal.py [PATH] [--port N] [--poll] [--no-server] [--once]
                       [--interval SECONDS] [--init]

    PATH            folder to watch (default: current dir)
    --port N        dashboard port (default: 8787)
    --poll          force polling watcher (use for /mnt/c or networked drives)
    --no-server     write files only, no dashboard server
    --once          generate output once and exit (CI / snapshot)
    --interval S    rescan/poll interval seconds (default: 4)
    --init          run `git init` if PATH is not a git repo
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import fnmatch
import hashlib
import html
import http.server
import json
import os
import pathlib
import re
import socketserver
import stat
import struct
import subprocess
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone

VERSION = "1.3.1"
SCHEMA_VERSION = 2
with open(__file__, "rb") as _source_file:
    ENGINE_SOURCE_SHA256 = hashlib.sha256(_source_file.read()).hexdigest()
OUTPUT_DIRNAME = ".git-real"
DEFAULT_PORT = 8787
FLEET_BIND_HOST = "127.0.0.1"  # the Fleet dashboard is loopback-only, never 0.0.0.0
DEFAULT_INTERVAL = 4.0
_FLEET_READ_LOCAL = threading.local()
LARGE_FILE_WARN = 5_000_000          # bytes; warn about big untracked/staged files
LARGE_FILE_CRIT = 50_000_000         # bytes; Git-LFS territory
DEBOUNCE_SECONDS = 0.75              # collapse bursts of fs events into one rescan

# stage_paths resource ceilings are implementation bounds, not safety thresholds.
# GIT_REAL still decides from the exact simulated manifest rather than a magic
# "N files is safe" cutoff.
STAGE_MAX_REQUEST_PATHS = 4096
STAGE_MAX_PATH_BYTES = 4096
STAGE_MAX_MANIFEST_ENTRIES = 50_000
STAGE_MAX_REPORTED_PATHS = 128
STAGE_MAX_METADATA_ENTRIES = 4096

# Untracked junk that should almost always be gitignored.
JUNK_DIR_NAMES = {
    "node_modules", "__pycache__", ".venv", "venv", "env", ".env.d",
    "dist", "build", ".next", ".nuxt", "target", "out", ".cache",
    "coverage", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".gradle",
    ".turbo", ".parcel-cache", "bower_components", ".terraform", "vendor",
}
JUNK_FILE_RULES = [re.compile(p, re.IGNORECASE) for p in [
    r".*\.pyc$", r".*\.pyo$", r".*\.log$", r"^\.ds_store$", r"^thumbs\.db$",
    r".*\.tmp$", r".*\.temp$", r".*\.bak$", r".*\.swp$", r".*\.swo$",
    r".*\.class$", r".*\.o$", r".*\.obj$", r".*\.egg-info$", r".*~$",
]]

# Suggested .gitignore additions, keyed by what triggers them.
GITIGNORE_SUGGESTIONS = {
    "node_modules": "node_modules/",
    "__pycache__": "__pycache__/",
    ".venv": ".venv/",
    "venv": "venv/",
    "env": "env/",
    "dist": "dist/",
    "build": "build/",
    ".next": ".next/",
    "target": "target/",
    "out": "out/",
    "coverage": "coverage/",
    ".pytest_cache": ".pytest_cache/",
    ".mypy_cache": ".mypy_cache/",
    ".cache": ".cache/",
    ".DS_Store": ".DS_Store",
    "Thumbs.db": "Thumbs.db",
    ".env": ".env",
    ".gradle": ".gradle/",
    ".terraform": ".terraform/",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".7z", ".rar", ".exe", ".dll", ".so", ".dylib", ".bin",
    ".wasm", ".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".flac", ".ogg",
    ".woff", ".woff2", ".ttf", ".otf", ".glb", ".gltf", ".fbx", ".obj",
    ".psd", ".ai", ".sketch", ".db", ".sqlite", ".pyc", ".class", ".o",
}




# ----------------------------------------------------------------------------
# formatting + remote-identity helpers
# ----------------------------------------------------------------------------
def human_size(n) -> str:
    """Human-readable byte size (e.g. 1536 -> '1.5 KB')."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "0 B"
    if n <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    f = float(n)
    i = 0
    while f >= 1024 and i < len(units) - 1:
        f /= 1024
        i += 1
    return f"{int(f)} {units[i]}" if i == 0 else f"{f:.1f} {units[i]}"


def _parse_ssh_config(path: str | None = None) -> list[tuple[list[str], dict]]:
    """Parse ~/.ssh/config into [(host_patterns, {hostname, identityfile, user}), ...]."""
    path = path or os.path.expanduser("~/.ssh/config")
    blocks: list[tuple[list[str], dict]] = []
    if not os.path.isfile(path):
        return blocks
    cur_hosts: list[str] | None = None
    cur: dict = {}
    try:
        with open(path, "r", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                # split key from value on first run of whitespace (or '=')
                m = re.match(r"^(\S+)\s*=?\s*(.*)$", line)
                if not m:
                    continue
                key, val = m.group(1).lower(), m.group(2).strip()
                if key == "host":
                    if cur_hosts is not None:
                        blocks.append((cur_hosts, cur))
                    cur_hosts = val.split()
                    cur = {}
                elif cur_hosts is not None and key in ("hostname", "identityfile", "user"):
                    cur.setdefault(key, val)
        if cur_hosts is not None:
            blocks.append((cur_hosts, cur))
    except OSError:
        pass
    return blocks


def redact_url_credentials(url: str) -> str:
    """Strip userinfo from a URL so a token embedded in a remote never leaves this function.

    credential-bearing HTTPS remote           -> https://***@github.com/o/r.git
    ssh://git@host/o/r.git                    -> unchanged (a bare username is not a secret)
    """
    if not url:
        return url
    def redact(match):
        scheme, userinfo = match.group(1), match.group(2)
        if scheme.lower().startswith(("http:", "https:")) or ":" in userinfo:
            return scheme + "***@"
        return match.group(0)
    redacted = re.sub(r"^([a-z][a-z0-9+.-]*://)([^/@]+)@", redact, url, flags=re.I)
    # Query strings/fragments are not required for displayed repository identity.
    return re.sub(r"[?#].*$", "?[redacted]", redacted) if "://" in redacted else redacted


def resolve_remote_identity(url: str, ssh_config_path: str | None = None) -> dict:
    """Display URL/basic Host-config hints, never authenticate or prove an account.

    Includes, Match/exec, system config, command-line overrides and SSH agent
    selection are outside this lightweight parser. No shell/config commands run.
    """
    # Never store credential-bearing userinfo. An HTTPS remote can carry a PAT
    # An HTTPS remote may contain a credential; the raw string would otherwise reach
    # git-real.json, the HTTP API, the dashboard HTML and the MCP response.
    url = redact_url_credentials(url)
    info = {
        "url": url, "scheme": None, "host": None,
        "is_ssh_alias": False,      # host string maps to a DIFFERENT real hostname
        "identity_pinned": False,   # ~/.ssh/config pins an IdentityFile for this host
        "identity_file": None, "real_host": None, "warning": None,
        "authentication_verified": False,
        "basis": "URL and basic user Host-block hints only; not effective SSH configuration or account proof",
    }
    if not url:
        return info
    if url.lower().startswith(("http://", "https://")):
        info["scheme"] = "https"
        hm = re.match(r"https?://(?:[^@/]+@)?([^/]+)/", url, flags=re.I)
        info["host"] = hm.group(1) if hm else None
        info["real_host"] = info["host"]
        info["warning"] = ("HTTPS remote - the push authenticates with a stored "
                           "credential/token, not an SSH key; the account can't be "
                           "verified from git config alone.")
        return info
    sm = re.match(r"^(?:ssh://)?(?:([^@]+)@)?([^:/]+)[:/](.+)$", url)
    if not sm:
        info["scheme"] = "unknown"
        return info
    info["scheme"] = "ssh"
    info["host"] = sm.group(2)
    merged = {}
    for patterns, cfg in _parse_ssh_config(ssh_config_path):
        positive = any(fnmatch.fnmatchcase(info["host"].lower(), pat.lower())
                       for pat in patterns if not pat.startswith("!"))
        negative = any(fnmatch.fnmatchcase(info["host"].lower(), pat[1:].lower())
                       for pat in patterns if pat.startswith("!"))
        if positive and not negative:
            for key, value in cfg.items():
                merged.setdefault(key, value)
    if merged:
        info["real_host"] = merged.get("hostname") or info["host"]
        info["is_ssh_alias"] = info["real_host"] != info["host"]
        info["identity_pinned"] = bool(merged.get("identityfile"))
        if merged.get("identityfile"):
            info["identity_file"] = os.path.basename(os.path.expanduser(merged["identityfile"]))
    if info["real_host"] is None:
        info["real_host"] = info["host"]
    # ambiguous only when a bare well-known host has NO pinned key and is NOT an alias
    if (info["host"] in ("github.com", "gitlab.com", "bitbucket.org")
            and not info["identity_pinned"] and not info["is_ssh_alias"]):
        info["warning"] = (f"Bare '{info['host']}' remote with no pinned key - the push "
                           f"identity is whatever default SSH key/agent answers, which may "
                           f"not be the intended account. Pin a Host alias + IdentityFile.")
    return info


# ----------------------------------------------------------------------------
# git interface (raw subprocess; no third-party deps)
# ----------------------------------------------------------------------------
def _fleet_work_timeout(default):
    context = globals().get("_FLEET_READ_LOCAL")
    deadline = getattr(context, "deadline", None)
    if deadline is None:
        return default
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Fleet observation work budget exceeded")
    return min(default, remaining)


def _fleet_checkpoint():
    _fleet_work_timeout(float("inf"))


def _native_git_path(path: str) -> str:
    """Translate Git for Windows separators without resolving aliases or dot segments."""
    return path.replace("/", os.sep)


class GitRepo:
    def __init__(self, root: str, *, git_environment: dict[str, str] | None = None):
        self.root = os.path.abspath(root)
        self.read_errors: list[str] = []
        self.git_environment = None if git_environment is None else dict(git_environment)

    def _run(self, *args, timeout=25, input_text=None):
        context = globals().get("_FLEET_READ_LOCAL")
        deadline = getattr(context, "deadline", None)
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "", 124, "Fleet observation work budget exceeded"
            timeout = min(timeout, remaining)
        try:
            r = subprocess.run(
                ["git", "--no-optional-locks", "-C", self.root,
                 "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", *args],
                capture_output=True, text=True, encoding="utf-8",
                errors="surrogateescape", timeout=timeout,
                input=input_text,
                env={**(os.environ if self.git_environment is None else self.git_environment),
                     "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0",
                     "GIT_NO_LAZY_FETCH": "1"},
            )
            return r.stdout, r.returncode, r.stderr
        except FileNotFoundError:
            return "", 127, "git not found on PATH"
        except subprocess.TimeoutExpired:
            return "", 124, "git command timed out"
        except Exception as e:  # noqa: BLE001
            return "", 1, str(e)

    def _required(self, *args, **kwargs):
        """A failed required inventory is unknown, never an empty collection."""
        out, rc, err = self._run(*args, **kwargs)
        if rc:
            self.read_errors.append(f"git {args[0]} inventory failed (rc={rc})")
        return out, rc, err

    def is_repo(self) -> bool:
        out, rc, _ = self._run("rev-parse", "--is-inside-work-tree")
        return rc == 0 and out.strip() == "true"

    def init(self):
        return self._run("init")

    def has_commits(self) -> bool:
        _, rc, _ = self._run("rev-parse", "--verify", "HEAD")
        return rc == 0

    # --- status -------------------------------------------------------------
    def status(self) -> dict:
        """Parse NUL-delimited porcelain; collapsed directories are never disposable."""
        try:
            _status_filter_preflight(self)
        except (OSError, ValueError, RuntimeError) as exc:
            out, rc, err = "", 1, str(exc)
        else:
            out, rc, err = self._run(
                "status", "--porcelain=v2", "-z", "--branch",
                "--untracked-files=normal", "--ignore-submodules=none")
        data = {
            "branch": None, "upstream": None, "ahead": 0, "behind": 0,
            "detached": False, "oid": None,
            "staged": [], "modified": [], "untracked": [], "conflicts": [],
            "renamed": [],
            "submodules": [], "ahead_behind_known": False,
            "ok": rc == 0,
            "complete": rc == 0,
            "error": None if rc == 0 else (err.strip() or f"git status failed (rc={rc})"),
        }
        if rc != 0:
            self.read_errors.append(data["error"])
            return data
        def malformed(message):
            data.update(ok=False, complete=False, error=message)
            self.read_errors.append(message)
            return data
        if out and not out.endswith("\0"):
            return malformed("Incomplete porcelain status framing")
        records = iter(out.split("\0"))
        for line in records:
            if not line:
                continue
            if line.startswith("# "):
                key, separator, value = line[2:].partition(" ")
                if key in {"branch.head", "branch.oid", "branch.upstream", "branch.ab"} and (not separator or not value):
                    return malformed("Malformed porcelain branch header")
            if line.startswith("# branch.head "):
                head = line.split(" ", 2)[2]
                if head == "(detached)":
                    data["detached"] = True
                else:
                    data["branch"] = head
            elif line.startswith("# branch.upstream "):
                data["upstream"] = line.split(" ", 2)[2]
            elif line.startswith("# branch.ab "):
                m = re.fullmatch(r"# branch\.ab \+([0-9]+) -([0-9]+)", line)
                if not m:
                    return malformed("Malformed porcelain ahead/behind header")
                data["ahead"], data["behind"] = int(m.group(1)), int(m.group(2))
                data["ahead_behind_known"] = True
            elif line.startswith("# branch.oid "):
                oid = line.split(" ", 2)[2]
                if oid != "(initial)" and not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", oid):
                    return malformed("Malformed porcelain branch object name")
                data["oid"] = oid
            elif line.startswith("1 ") or line.startswith("2 "):
                renamed = line.startswith("2 ")
                parts = line.split(" ", 9 if renamed else 8)
                if len(parts) != (10 if renamed else 9) or len(parts[1]) != 2:
                    return malformed("Malformed porcelain status record")
                xy = parts[1]
                path = parts[-1]
                if not path:
                    return malformed("Missing porcelain status path")
                if renamed:
                    original = next(records, None)
                    if not original:
                        return malformed("Truncated rename record")
                    data["renamed"].append(path)
                if parts[2].startswith("S"):
                    data["submodules"].append({"path": path, "state": parts[2]})
                staged_flag, work_flag = xy[0], xy[1]
                if staged_flag != ".":
                    data["staged"].append({"path": path, "x": staged_flag,
                                           "mode": parts[4], "oid": parts[7]})
                if work_flag != ".":
                    data["modified"].append({"path": path, "y": work_flag})
            elif line.startswith("u "):
                parts = line.split(" ", 10)
                if len(parts) != 11 or not parts[-1]:
                    return malformed("Malformed conflict record")
                data["conflicts"].append(parts[-1])
            elif line.startswith("? "):
                if not line[2:]:
                    return malformed("Missing untracked status path")
                data["untracked"].append(line[2:])
            elif not line.startswith("# "):
                return malformed("Unknown porcelain status record")
        if data["oid"] is None or (data["branch"] is None and not data["detached"]):
            return malformed("Missing porcelain branch evidence")
        return data

    def index_blob_size(self, path: str) -> int | None:
        """Return the staged blob size for *path*, or None when no blob is staged."""
        out, rc, _ = self._required("cat-file", "-s", f":{path}")
        if rc != 0:
            return None
        try:
            return int(out.strip())
        except (TypeError, ValueError):
            self.read_errors.append("Malformed staged blob size")
            return None

    def index_inventory(self) -> dict:
        """Metadata only: detect status-hidden work and fingerprint the index."""
        out, rc, _ = self._required("ls-files", "--stage", "-v", "-z")
        data = {"hidden_paths": [], "gitlinks": [], "unmerged_paths": [],
                "fingerprint": hashlib.sha256(out.encode("utf-8", "surrogateescape")).hexdigest()}
        if rc:
            return data
        if out and not out.endswith("\0"):
            self.read_errors.append("Incomplete index inventory framing")
            return data
        seen = set()
        for row in out.split("\0"):
            if not row:
                continue
            tag, _, rest = row.partition(" ")
            meta, sep, path = rest.partition("\t")
            fields = meta.split()
            if (not sep or len(tag) != 1 or tag.upper() not in "HSMRCK?U" or len(fields) != 3
                    or not path or os.path.isabs(path)
                    or any(part in ("", ".", "..") for part in path.split("/"))
                    or fields[0] not in ("100644", "100755", "120000", "160000")
                    or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", fields[1])
                    or fields[2] not in ("0", "1", "2", "3") or (path, fields[2]) in seen):
                self.read_errors.append("Malformed index inventory")
                continue
            seen.add((path, fields[2]))
            if tag.islower() or tag.upper() == "S":
                data["hidden_paths"].append({"path": path, "flag": tag})
            if fields[0] == "160000":
                data["gitlinks"].append(path)
            if fields[2] != "0":
                data["unmerged_paths"].append(path)
        return data

    def worktrees(self) -> list[dict]:
        out, rc, _ = self._required("worktree", "list", "--porcelain", "-z")
        if rc:
            return []
        rows, row = [], {}
        for field in out.split("\0"):
            if not field:
                if row:
                    rows.append(row)
                    row = {}
                continue
            key, _, value = field.partition(" ")
            if key == "worktree":
                row["path"] = _native_git_path(value)
            else:
                row[key] = value or True
        if row:
            rows.append(row)
        if not rows or any(not r.get("path") for r in rows):
            self.read_errors.append("Missing or malformed worktree inventory")
        return rows

    def refs_inventory(self) -> dict[str, str]:
        out, rc, _ = self._required(
            "for-each-ref", "--format=%(refname) %(objectname)")
        refs = {}
        if not rc:
            for line in out.splitlines():
                fields = line.split()
                if len(fields) != 2 or not re.fullmatch(r"[0-9a-f]{40,64}", fields[1]):
                    self.read_errors.append("Malformed ref inventory")
                    continue
                refs[fields[0]] = fields[1]
        return refs

    def staged_blob_sizes(self, staged: list[dict]) -> dict[str, int]:
        oids = sorted({s["oid"] for s in staged
                       if s.get("x") != "D" and s.get("mode") != "160000"
                       and re.fullmatch(r"[0-9a-f]{40,64}", s.get("oid", ""))})
        if not oids:
            return {}
        out, rc, _ = self._required(
            "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            input_text="\n".join(oids) + "\n")
        sizes = {}
        for line in out.splitlines() if not rc else []:
            fields = line.split()
            if len(fields) == 3 and fields[0] in oids and fields[1] == "blob" and fields[2].isdigit():
                sizes[fields[0]] = int(fields[2])
            else:
                self.read_errors.append("Staged blob metadata is missing or malformed")
        if len(sizes) != len(oids):
            self.read_errors.append("Staged blob size inventory is incomplete")
        return sizes

    def branch_retirement(self) -> dict:
        """Governed branch retirement receipts and any unfinished run (metadata only)."""
        data = {"complete": False, "pending": "unknown", "receipt_count": None}
        out, rc, _ = self._run("rev-parse", "--path-format=absolute", "--git-common-dir")
        if rc or not out.strip():
            return data
        common = out.rstrip("\n")
        pending = os.path.join(common, RETIREMENT_PENDING)
        folder = os.path.join(common, RETIREMENT_DIRNAME)
        try:
            data["pending"] = "present" if os.path.lexists(pending) else "absent"
            count = 0
            if os.path.lexists(folder):
                if not stat.S_ISDIR(os.lstat(folder).st_mode):
                    raise OSError("retirement folder is not ordinary")
                with os.scandir(folder) as runs:
                    for run in runs:
                        if run.is_dir(follow_symlinks=False) and os.path.isfile(os.path.join(run.path, "receipt.json")):
                            count += 1
                            if count > 10_000:
                                raise OSError("retirement receipts exceed the bounded inventory")
            data.update(receipt_count=count, complete=True, folder=folder)
        except OSError:
            data["complete"] = False
        return data

    def operation_markers(self) -> dict:
        names = ("index.lock", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD",
                 "rebase-merge", "rebase-apply", "sequencer", "BISECT_START")
        out, rc, _ = self._required("rev-parse", "--git-path", "index")
        if rc or not out.strip():
            return {"index_locked": True, "active_operations": ["unknown"]}
        index = out.rstrip("\n")
        if not os.path.isabs(index):
            index = os.path.join(self.root, index)
        gitdir = os.path.dirname(index)
        markers = {"index_locked": os.path.lexists(index + ".lock"),
                   "active_operations": [n for n in names[1:] if os.path.lexists(os.path.join(gitdir, n))],
                   "merge_parents": []}
        if "MERGE_HEAD" in markers["active_operations"]:
            try:
                path = os.path.join(gitdir, "MERGE_HEAD")
                if not stat.S_ISREG(os.lstat(path).st_mode):
                    raise ValueError("MERGE_HEAD is not a regular file")
                with open(path, "rb") as stream:
                    raw = stream.read(65537)
                parents = raw.decode("ascii").splitlines()
                if (len(raw) > 65536 or not parents
                        or any(not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", p) for p in parents)):
                    raise ValueError("Malformed MERGE_HEAD parent inventory")
                out, rc, _ = self._required(
                    "cat-file", "--batch-check=%(objectname) %(objecttype)",
                    input_text="\n".join(parents) + "\n")
                if rc or out.splitlines() != [p + " commit" for p in parents]:
                    raise ValueError("MERGE_HEAD parents are not verified commit objects")
                markers["merge_parents"] = parents
            except (OSError, UnicodeError, ValueError) as exc:
                self.read_errors.append(str(exc))
        return markers

    def ignored_entries(self) -> list[str]:
        """Ignored files, directories collapsed (node_modules/ as one entry)."""
        out, rc, _ = self._required(
            "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"
        )
        if rc != 0:
            return []
        return [entry for entry in out.split("\0") if entry]

    def untracked_entries(self) -> list[str]:
        """Include empty directories, which status omits but clean -d removes."""
        out, rc, _ = self._required(
            "ls-files", "--others", "--directory", "--exclude-standard", "-z")
        return [entry for entry in out.split("\0") if entry] if not rc else []

    def branches(self) -> list[dict]:
        fmt = "%(refname:short)\t%(upstream:short)\t%(upstream:track)\t%(committerdate:relative)\t%(objectname:short)\t%(contents:subject)"
        out, rc, _ = self._required("for-each-ref", f"--format={fmt}", "refs/heads")
        result = []
        if rc != 0:
            return result
        for line in out.splitlines():
            f = line.split("\t", 5)
            while len(f) < 6:
                f.append("")
            result.append({
                "name": f[0], "upstream": f[1] or None, "track": f[2] or "",
                "last_commit_rel": f[3], "oid": f[4], "subject": f[5],
            })
        return result

    def default_branch(self) -> str | None:
        out, rc, _ = self._run("symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD")
        if rc == 0 and out.strip():
            return out.strip().split("/", 1)[-1]
        names = {b["name"] for b in self.branches()}
        for cand in ("main", "master", "trunk", "develop"):
            if cand in names:
                return cand
        return None

    def merged_branches(self, base: str) -> set[str]:
        out, rc, _ = self._required("branch", "--merged", base, "--format=%(refname:short)")
        if rc != 0:
            return set()
        return {l.strip() for l in out.splitlines() if l.strip()}

    def unpushed_commits(self, has_upstream: bool) -> list[dict]:
        # No upstream tracking branch -> there is nothing to be "ahead" of, so
        # This is only a current-upstream subject preview. Without an upstream,
        # leave the preview empty; build_state separately reports publication
        # uncertainty and all-local-ref coverage. Empty preview is not proof.
        if not has_upstream:
            return []
        out, rc, _ = self._required("log", "@{upstream}..HEAD", "--pretty=%h\t%s", "-n", "50")
        if rc != 0:
            return []
        commits = []
        for line in out.splitlines():
            h, _, s = line.partition("\t")
            if h:
                commits.append({"hash": h, "subject": s})
        return commits

    def stashes(self) -> list[str]:
        out, rc, _ = self._required("stash", "list")
        if rc != 0:
            return []
        return [l for l in out.splitlines() if l.strip()]

    def last_commit(self) -> dict | None:
        out, rc, _ = self._run("log", "-1", "--pretty=%h\t%an\t%ar\t%s")
        if rc != 0 or not out.strip():
            return None
        h, an, ar, s = (out.strip().split("\t", 3) + ["", "", "", ""])[:4]
        return {"hash": h, "author": an, "when": ar, "subject": s}

    def remotes(self) -> list[str]:
        out, rc, _ = self._required("remote")
        if rc != 0:
            return []
        return [l for l in out.splitlines() if l.strip()]

    def remote_url(self, name: str = "origin") -> str | None:
        out, rc, _ = self._run("remote", "get-url", name)
        if rc == 0 and out.strip():
            return out.strip()
        return None

    def toplevel(self) -> str | None:
        """Absolute path of the repo root that actually owns self.root (walks up)."""
        out, rc, _ = self._run("rev-parse", "--show-toplevel")
        if rc == 0 and out.strip():
            return os.path.abspath(out.strip())
        return None

    # --- stash triage -------------------------------------------------------
    def _patch_reverse_applies(self, patch: str) -> bool | None:
        """True if `patch` reverse-applies cleanly (its changes are already present)."""
        try:
            r = subprocess.run(
                ["git", "-C", self.root, "apply", "--reverse", "--check", "-"],
                input=patch, capture_output=True, text=True, timeout=_fleet_work_timeout(15),
            )
            return r.returncode == 0
        except Exception:  # noqa: BLE001
            return None

    def stash_details(self, limit: int | None = None) -> list[dict]:
        """Per-stash triage so a caller can tell dead/superseded from unmerged work.

        verdict: 'empty' (captured nothing) | 'superseded' (reverse-applies to the
        working tree) | 'unmerged' (content NOT cleanly in the working tree -
        PRESERVE before dropping) | 'unknown' (inspection failed).

        Reverse-apply proves working-tree presence, not committed recovery in HEAD.
        Untracked stash parents are included. A failed show is unknown, not empty.
        """
        if limit is None:
            limit = int(os.environ.get("GITREAL_STASH_INSPECT_LIMIT", "200"))
        out, rc, err = self._run("stash", "list", "--format=%gd%x00%gs%x00%cr")
        if rc != 0:
            return [{
                "ref": None, "message": "", "age": "", "files": None,
                "added": 0, "deleted": 0,
                "already_in_working_tree": None, "already_in_head": None,
                "presence_basis": "working_tree",
                "verdict": "unknown", "inspection_ok": False,
                "error": err.strip() or f"stash list failed (rc={rc})",
            }]
        if not out.strip():
            return []
        details = []
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\x00")
            ref = parts[0] if parts else ""
            msg = parts[1] if len(parts) > 1 else ""
            age = parts[2] if len(parts) > 2 else ""
            if not ref:
                continue
            if len(details) >= limit:
                continue
            stat_out, stat_rc, stat_err = self._run(
                "stash", "show", "--include-untracked", "--numstat", ref)
            if stat_rc != 0:
                details.append({
                    "ref": ref, "message": msg, "age": age, "files": None,
                    "added": 0, "deleted": 0,
                    "already_in_working_tree": None, "already_in_head": None,
                    "presence_basis": "working_tree",
                    "verdict": "unknown", "inspection_ok": False,
                    "error": stat_err.strip() or f"stash show failed (rc={stat_rc})",
                })
                continue
            files = added = deleted = 0
            for sline in stat_out.splitlines():
                cols = sline.split("\t")
                if len(cols) >= 3:
                    files += 1
                    if cols[0].isdigit():
                        added += int(cols[0])
                    if cols[1].isdigit():
                        deleted += int(cols[1])
            already = None
            inspection_ok = True
            if files > 0:
                patch, pc, perr = self._run(
                    "stash", "show", "--include-untracked", "-p", ref)
                if pc != 0:
                    details.append({
                        "ref": ref, "message": msg, "age": age, "files": files,
                        "added": added, "deleted": deleted,
                        "already_in_working_tree": None, "already_in_head": None,
                        "presence_basis": "working_tree",
                        "verdict": "unknown", "inspection_ok": False,
                        "error": perr.strip() or f"stash show -p failed (rc={pc})",
                    })
                    continue
                if patch.strip():
                    already = self._patch_reverse_applies(patch)
                    if already is None:
                        inspection_ok = False
            if files == 0:
                verdict = "empty"
            elif already is True:
                verdict = "superseded"
            elif already is False:
                verdict = "unmerged"
            else:
                verdict = "unknown"
            details.append({
                "ref": ref, "message": msg, "age": age, "files": files,
                "added": added, "deleted": deleted,
                "already_in_working_tree": already,
                "already_in_head": None,
                "presence_basis": "working_tree",
                "verdict": verdict,
                "inspection_ok": inspection_ok and verdict != "unknown",
            })
        return details

    def object_storage(self) -> dict:
        """Cheap metadata inventory, never a reachability or content scan."""
        data = {
            "complete": False, "errors": [], "loose_count": None,
            "loose_bytes": None, "packed_count": None, "pack_count": None,
            "packed_kib": None, "pack_bytes": None, "garbage_count": None,
            "garbage_bytes": None,
            "effective_loose_threshold": None, "fanout_threshold": None,
            "max_fanout": None, "sampled_fanout": "17", "sampled_fanout_count": None,
            "gc_log": {"status": "unknown"},
            "pending_maintenance": {"status": "unknown"},
            "maintenance_required": None, "inventory_fingerprint": None,
            "config_fingerprint": None, "unsupported_reasons": [],
        }
        errors = data["errors"]
        try:
            raw, rc, _ = self._run("count-objects", "-v")
            if rc:
                raise ValueError("git count-objects inventory failed")
            counts = {}
            for line in raw.splitlines():
                key, sep, value = line.partition(":")
                if not sep or key in counts:
                    raise ValueError("Malformed object count inventory")
                if key == "alternate":
                    data["unsupported_reasons"].append("alternate object store")
                    continue
                if key not in ("count", "size", "in-pack", "packs", "size-pack", "prune-packable", "garbage", "size-garbage"):
                    raise ValueError("Unknown object count inventory field")
                if not value.strip().isdigit():
                    raise ValueError("Malformed object count inventory value")
                counts[key] = int(value.strip())
            if set(counts) != {"count", "size", "in-pack", "packs", "size-pack", "prune-packable", "garbage", "size-garbage"}:
                raise ValueError("Incomplete object count inventory")
            data.update(packed_count=counts["in-pack"], pack_count=counts["packs"],
                        packed_kib=counts["size-pack"], pack_bytes=counts["size-pack"] * 1024,
                        garbage_count=counts["garbage"], garbage_bytes=counts["size-garbage"] * 1024)

            cfg, rc, _ = self._run("config", "--null", "--list")
            if rc or (cfg and not cfg.endswith("\0")):
                raise ValueError("Git configuration inventory failed")
            data["config_fingerprint"] = hashlib.sha256(
                cfg.encode("utf-8", "surrogateescape")).hexdigest()
            config = {}
            for record in cfg.split("\0"):
                if record:
                    key, sep, value = record.partition("\n")
                    if not sep or not key:
                        raise ValueError("Malformed Git configuration inventory")
                    config[key.lower()] = value
            for key in config:
                if (key.startswith("extensions.") and key != "extensions.objectformat"
                        or key.endswith(".promisor") or key.startswith("repack.")):
                    data["unsupported_reasons"].append("unsupported object-storage Git configuration")
                    break
            def numeric(name, default):
                value = config.get(name, str(default))
                if not re.fullmatch(r"\d+", value):
                    raise ValueError("Malformed object-maintenance threshold configuration")
                return int(value)
            auto = numeric("gc.auto", 6700)
            limit = numeric("gc.autopacklimit", 50)
            data["effective_loose_threshold"] = auto
            data["effective_pack_threshold"] = limit
            # Git samples fanout 17, not the fullest of all 256 buckets.
            # Disabled auto-GC does not erase a pre-existing object backlog.
            trigger = auto or 6700
            data["fanout_threshold"] = (trigger + 255) // 256

            def git_path(name):
                value, code, _ = self._run("rev-parse", "--git-path", name)
                if code or not value.strip():
                    raise ValueError("Git object-storage path could not be resolved")
                path = value.rstrip("\n")
                return os.path.abspath(path if os.path.isabs(path) else os.path.join(self.root, path))

            objects = git_path("objects")
            if not stat.S_ISDIR(os.lstat(objects).st_mode):
                raise ValueError("Object store is not an ordinary directory")
            inventory = hashlib.sha256()
            loose_count = loose_bytes = 0
            fanouts = {}
            oid_tail = 38 if config.get("extensions.objectformat", "sha1") == "sha1" else 62
            if config.get("extensions.objectformat", "sha1") not in ("sha1", "sha256"):
                raise ValueError("Unsupported Git object format")
            def walk_error(exc):
                raise exc

            for directory, dirs, files in os.walk(objects, followlinks=False, onerror=walk_error):
                _fleet_checkpoint()
                dirs.sort()
                for name in sorted(dirs + files):
                    _fleet_checkpoint()
                    path = os.path.join(directory, name)
                    info = os.lstat(path)
                    if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                        raise ValueError("Object store contains an unsafe file type")
                    relative = os.path.relpath(path, objects).replace(os.sep, "/")
                    inventory.update(f"{relative}\0{info.st_mode}\0{info.st_size}\0{info.st_mtime_ns}\0".encode("utf-8", "surrogateescape"))
                    parts = relative.split("/")
                    if (stat.S_ISREG(info.st_mode) and len(parts) == 2
                            and re.fullmatch(r"[0-9a-f]{2}", parts[0])
                            and re.fullmatch(r"[0-9a-f]{" + str(oid_tail) + r"}", parts[1])):
                        loose_count += 1
                        loose_bytes += info.st_size
                        fanouts[parts[0]] = fanouts.get(parts[0], 0) + 1
                    if relative == "info/alternates":
                        data["unsupported_reasons"].append("alternate object store")
                    if relative.startswith("pack/") and relative.endswith((".promisor", ".keep")):
                        data["unsupported_reasons"].append("promisor or protected pack")
            if loose_count != counts["count"]:
                raise ValueError("Git and filesystem loose-object inventories disagree")
            data.update(loose_count=loose_count, loose_bytes=loose_bytes,
                        max_fanout=max(fanouts.values(), default=0),
                        sampled_fanout_count=fanouts.get("17", 0),
                        inventory_fingerprint=inventory.hexdigest())

            log = git_path("gc.log")
            if os.path.lexists(log):
                info = os.lstat(log)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 8192:
                    raise ValueError("gc.log is unsafe or exceeds bounded inspection size")
                with open(log, "rb") as stream:
                    content = stream.read(8193)
                if len(content) != info.st_size:
                    raise ValueError("gc.log changed during inspection")
                warning = b"warning: There are too many unreachable loose objects; run 'git prune' to remove them."
                recognized = content.strip() == warning
                data["gc_log"] = {
                    "status": "loose_unreachable_warning" if recognized else "other",
                    "size_bytes": info.st_size, "sha256": hashlib.sha256(content).hexdigest(),
                    "mtime_ns": info.st_mtime_ns,
                }
            else:
                data["gc_log"] = {"status": "absent"}
            pending = git_path("dmr-object-maintenance.pending")
            if os.path.lexists(pending):
                info = os.lstat(pending)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                    raise ValueError("Maintenance recovery marker is unsafe or oversized")
                with open(pending, "rb") as stream:
                    content = stream.read(4097)
                if len(content) != info.st_size:
                    raise ValueError("Maintenance recovery marker changed during inspection")
                data["pending_maintenance"] = {
                    "status": "present", "size_bytes": info.st_size,
                    "sha256": hashlib.sha256(content).hexdigest(), "mtime_ns": info.st_mtime_ns,
                }
            else:
                data["pending_maintenance"] = {"status": "absent"}
            data["maintenance_required"] = bool(
                loose_count >= trigger or data["sampled_fanout_count"] > data["fanout_threshold"]
                or counts["packs"] > limit > 0 or counts["garbage"] > 0
                or data["gc_log"]["status"] != "absent"
                or data["pending_maintenance"]["status"] != "absent"
            )
            data["complete"] = True
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
        data["unsupported_reasons"] = sorted(set(data["unsupported_reasons"]))
        return data

    # --- push weight --------------------------------------------------------
    def pack_size_bytes(self) -> int:
        """Approx on-disk object size (loose + packed), in bytes."""
        out, rc, _ = self._run("count-objects", "-v")
        if rc != 0:
            return 0
        total = 0
        for line in out.splitlines():
            if line.startswith(("size:", "size-pack:")):
                try:
                    total += int(line.split(":", 1)[1].strip()) * 1024  # KiB -> bytes
                except (ValueError, IndexError):
                    pass
        return total

    def largest_tracked_blobs(self, n: int = 5) -> list[dict]:
        """Largest files tracked in HEAD - the drivers of clone/push weight."""
        out, rc, _ = self._run("ls-tree", "-r", "-l", "HEAD")
        if rc != 0:
            return []
        rows = []
        for line in out.splitlines():
            head, _, path = line.partition("\t")
            if not path:
                continue
            meta = head.split()
            if len(meta) < 4 or meta[1] != "blob" or not meta[3].isdigit():
                continue
            rows.append({"path": path, "size": int(meta[3])})
        rows.sort(key=lambda r: r["size"], reverse=True)
        return rows[:n]


# ----------------------------------------------------------------------------
# working-tree classification
# ----------------------------------------------------------------------------
def classify_untracked(root: str, path: str) -> str:
    """Never infer recoverability from a filename, extension, or directory name.

    A binary, backup, log, cache, or build directory can contain the only copy
    of human work. Artifact hints remain available separately for commit review.
    """
    return "new"


def artifact_hint(path: str) -> bool:
    """A name-based review hint, deliberately NOT deletion evidence.

    Directory names count only as directories: a file named ``target`` or ``out``
    is not a ``target/`` or ``out/`` tree. Untracked directories arrive as ``dir/``.
    """
    parts = path.rstrip("/").split("/")
    directories = parts if path.endswith("/") else parts[:-1]
    if any(part in JUNK_DIR_NAMES for part in directories):
        return True
    return any(r.match(parts[-1]) for r in JUNK_FILE_RULES)


REVIEWED_ARTIFACTS_FILE = ".gitreal-reviewed-artifacts"


def reviewed_artifact_entries(repo) -> list:
    """Reviewed exceptions to the artifact-name rule, read from HEAD only.

    One repository-relative path per line; an entry ending in ``/`` covers that
    directory. Blank lines and ``#`` comments are ignored, and absolute or ``..``
    entries are rejected. HEAD, not the index or working tree, is the reference: an
    exception applies only after its own commit, so it is always a separate,
    reviewable change and can never admit the files staged beside it.
    """
    out, rc, _ = repo._run("show", "HEAD:" + REVIEWED_ARTIFACTS_FILE, timeout=30)
    if rc:
        return []
    entries = []
    for line in out.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith("/") or ".." in entry.rstrip("/").split("/"):
            continue
        entries.append(entry)
    return entries


def _reviewed_artifact(path: str, entries: list) -> bool:
    path = path.rstrip("/")
    return any((path + "/").startswith(e) if e.endswith("/") else path == e for e in entries)


def mark_established_paths(repo, files: list) -> None:
    """Mark commit candidates that follow what HEAD already tracks.

    An artifact-like path is established when HEAD already tracks that path, files
    under the same artifact-named directory (e.g. a vendored ``vendor/`` tree), or a
    same-rule file in the same directory. A path listed in HEAD's reviewed
    exceptions file is established as ``"reviewed"``. A large file is established
    when its HEAD version was already large, so the change is stored as a delta.
    HEAD, not the index, is the reference: freshly staged files never establish
    themselves.
    """
    if any(f.get("artifact_candidate") for f in files):
        reviewed = reviewed_artifact_entries(repo)
        for f in files:
            if (f.get("artifact_candidate") and f.get("category") != "junk"
                    and _reviewed_artifact(f["path"], reviewed)):
                f["artifact_established"] = "reviewed"
        out, rc, _ = repo._run("ls-tree", "-r", "-z", "--name-only", "HEAD", timeout=120)
        if rc == 0:
            committed, dirs, names = set(), set(), {}
            for path in out.split("\0"):
                if not path:
                    continue
                committed.add(path)
                parts = path.split("/")
                for i in range(1, len(parts)):
                    dirs.add("/".join(parts[:i]) + "/")
                names.setdefault("/".join(parts[:-1]), []).append(parts[-1])
            for f in files:
                if (not f.get("artifact_candidate") or f.get("category") == "junk"
                        or f.get("artifact_established") == "reviewed"):
                    continue
                path = f["path"].rstrip("/")
                parts = path.split("/")
                trigger = next((i for i, part in enumerate(parts[:-1]) if part in JUNK_DIR_NAMES), None)
                if path in committed:
                    f["artifact_established"] = True
                elif trigger is not None:
                    f["artifact_established"] = "/".join(parts[:trigger + 1]) + "/" in dirs
                else:
                    rule = next((r for r in JUNK_FILE_RULES if r.match(parts[-1])), None)
                    f["artifact_established"] = bool(rule) and any(
                        rule.match(name) for name in names.get("/".join(parts[:-1]), []))
    for f in files:
        if f.get("large") and not f.get("huge") and not f.get("untracked") and f.get("x") != "A":
            out, rc, _ = repo._run("cat-file", "-s", "HEAD:" + f["path"].rstrip("/"))
            f["large_already_tracked"] = (rc == 0 and out.strip().isdigit()
                                          and int(out.strip()) >= LARGE_FILE_WARN)


def protected_commit_path(path: str) -> bool:
    """Filename-only exclusion; this is not a repository-content secret scan."""
    base = path.rsplit("/", 1)[-1].lower()
    return (
        (base == ".env" or base.startswith(".env.")) and base != ".env.example"
        or base in {"id_rsa", "id_ed25519", "gcp-service-account.json"}
        or base.endswith((".key", ".pem", ".p12", ".pfx", ".db", ".sqlite", ".sqlite3"))
    )




# ----------------------------------------------------------------------------
# scoring
# ----------------------------------------------------------------------------
def verdict_band(score: int, positive_is_good=True) -> str:
    if score >= 80:
        return "GO"
    if score >= 40:
        return "CAUTION"
    return "STOP"


def summarize_stashes(stash_lines: list[str], details: list[dict]) -> dict:
    """Combine stash list + inspected detail. Truncation and unknown are first-class."""
    list_failed = any(
        d.get("ref") is None and d.get("inspection_ok") is False for d in details
    )
    if list_failed and not stash_lines:
        err = next((d.get("error") for d in details if d.get("error")), "stash list failed")
        return {
            "count": None, "inspected": 0, "uninspected": None,
            "empty": 0, "superseded": 0, "unmerged": 0, "unknown": 1,
            "inspection_complete": False, "error": err,
        }
    inspected = [d for d in details if d.get("ref")]
    unknown = sum(1 for d in inspected if d.get("verdict") == "unknown")
    uninspected = max(0, len(stash_lines) - len(inspected))
    complete = (
        uninspected == 0
        and unknown == 0
        and all(d.get("inspection_ok", True) for d in inspected)
    )
    return {
        "count": len(stash_lines),
        "inspected": len(inspected),
        "uninspected": uninspected,
        "empty": sum(1 for d in inspected if d.get("verdict") == "empty"),
        "superseded": sum(1 for d in inspected if d.get("verdict") == "superseded"),
        "unmerged": sum(1 for d in inspected if d.get("verdict") == "unmerged"),
        "unknown": unknown,
        "inspection_complete": complete,
    }


def resolved_merge_commit(state: dict) -> bool:
    """Only a verified, fully resolved normal merge can finish via plain commit."""
    return bool(
        state.get("active_operations") == ["MERGE_HEAD"]
        and state.get("merge_parents")
        and not state.get("index_locked")
        and state.get("status", {}).get("conflicts") == []
        and state.get("index_inventory", {}).get("unmerged_paths") == []
    )


def compute_scores(state: dict) -> dict:
    st = state.get("status") or {}
    files = state.get("files") or []
    read_failed = (
        st.get("ok") is not True
        or st.get("complete") is not True
        or state.get("read_complete") is False
    )
    if read_failed:
        reason = st.get("error") or "; ".join(state.get("read_errors") or []) or "Git read failed."
        msg = f"Git status was not read successfully: {reason}"
        return {
            "safe_commit": 0, "safe_commit_band": "STOP",
            "safe_commit_label": "GIT READ FAILED",
            "safe_commit_reasons": [f"{msg} Not a verified clean tree."],
            "safe_delete": 0, "safe_delete_band": "STOP",
            "safe_delete_label": "GIT READ FAILED",
            "safe_delete_reasons": [f"{msg} Discard is not approved."],
            "unpreserved_work": ["unknown"],
        }

    n_staged = len(st.get("staged") or [])
    n_modified = len(st.get("modified") or [])
    n_conflicts = len(st.get("conflicts") or [])
    untracked_new = [f for f in files if f.get("untracked") or f.get("category") in ("new", "junk")]
    n_untracked = max(len(untracked_new), len(st.get("untracked") or []))
    commit_files = [f for f in files if f.get("staged")] if n_staged else files
    recorded_files = [f for f in commit_files if f.get("x") != "D"]
    # Paths that follow what HEAD already tracks are review notes, not blocks.
    untracked_junk = [f for f in recorded_files if (f.get("artifact_candidate") or f.get("category") == "junk")
                      and not f.get("artifact_established")]
    established_artifacts = [f for f in recorded_files if f.get("artifact_established")]
    large_files = [f for f in recorded_files if f.get("large") and not f.get("large_already_tracked")]
    changed_large = [f for f in recorded_files if f.get("large") and f.get("large_already_tracked")]
    protected = [f for f in recorded_files if protected_commit_path(f["path"])]
    has_dirty = bool(n_staged or n_modified or n_conflicts or n_untracked)
    unpushed = state.get("unpushed") or []
    unpreserved = []
    if n_conflicts:
        unpreserved.append("conflicts")
    if n_staged:
        unpreserved.append("staged")
    if n_modified:
        unpreserved.append("modified")
    if n_untracked:
        unpreserved.append("untracked_new")

    # ---- Safe Commit % : how clean/safe is committing right now? ------------
    sc = 100
    sc_reasons = []
    if not has_dirty:
        sc_reasons.append("Working tree is clean - nothing to commit.")
    elif has_dirty:
        if n_conflicts:
            sc = 0
            sc_reasons.append(f"{n_conflicts} unmerged/conflicted path(s).")
        if untracked_junk:
            sc -= 25
            _jn = ", ".join(f["path"] for f in untracked_junk[:3])
            _jm = f" +{len(untracked_junk) - 3} more" if len(untracked_junk) > 3 else ""
            sc_reasons.append(f"{len(untracked_junk)} possible artifact path(s), review origin before committing: {_jn}{_jm}.")
        if large_files:
            sc = min(sc - 21, 79)
            _lg = ", ".join(f"{f['path']} ({human_size(f.get('size', 0))})" for f in large_files[:3])
            _lm = f" +{len(large_files) - 3} more" if len(large_files) > 3 else ""
            sc_reasons.append(f"{len(large_files)} large file(s) - will bloat history: {_lg}{_lm}.")
        reviewed_artifacts = [f for f in established_artifacts if f.get("artifact_established") == "reviewed"]
        located_artifacts = [f for f in established_artifacts if f.get("artifact_established") != "reviewed"]
        if located_artifacts:
            _en = ", ".join(f["path"] for f in located_artifacts[:3])
            _em = f" +{len(located_artifacts) - 3} more" if len(located_artifacts) > 3 else ""
            sc_reasons.append(f"Review note: {len(located_artifacts)} artifact-like path(s) follow a location "
                              f"HEAD already tracks: {_en}{_em}.")
        if reviewed_artifacts:
            _rn = ", ".join(f["path"] for f in reviewed_artifacts[:3])
            _rm = f" +{len(reviewed_artifacts) - 3} more" if len(reviewed_artifacts) > 3 else ""
            sc_reasons.append(f"Review note: {len(reviewed_artifacts)} artifact-like path(s) are listed in HEAD's "
                              f"{REVIEWED_ARTIFACTS_FILE}: {_rn}{_rm}.")
        if changed_large:
            _cl = ", ".join(f"{f['path']} ({human_size(f.get('size', 0))})" for f in changed_large[:3])
            sc_reasons.append(f"Review note: {len(changed_large)} file(s) already large in HEAD changed; "
                              f"Git stores the change as a delta: {_cl}.")
        if (n_staged + n_modified + len(untracked_new)) > 200:
            sc -= 15
            sc_reasons.append("Very large changeset (>200 files) - possible accidental `git add -A`.")
        if sc == 100:
            sc_reasons.append("No detected structural commit hazards; review only the intended staged paths.")
    if protected:
        sc = 0
        sc_reasons.append("Protected local-data/key filename(s) must not be committed: "
                          + ", ".join(repr(f["path"]) for f in protected[:5]))
    if any(f.get("huge") for f in recorded_files):
        sc = min(sc, 39)
    if state.get("index_locked") or (state.get("active_operations") and not resolved_merge_commit(state)):
        sc = 0
        sc_reasons.append("Index lock or Git operation in progress; resolve its intended workflow first.")
    if st.get("detached"):
        sc = 0
        sc_reasons.append("Detached HEAD has no durable branch destination; retain work on a named branch first.")
    sc = max(0, min(100, sc))

    # Discard summary only. Exact operation verdicts below supply safety evidence.
    sd = 100
    sd_reasons = []
    if not has_dirty:
        sd = 100
        sd_reasons.append("No ordinary working-tree changes detected; not blanket reset/clean/stash approval.")
    else:
        if n_untracked:
            # Never-committed work is unrecoverable, so this must land BELOW the
            # CAUTION/STOP boundary (40), not exactly on it. A flat -60 from 100
            # scored 40 and read as OK_TO_DISCARD to the MCP client.
            sd = min(sd - 60, 39)
            sd_reasons.append(f"{n_untracked} untracked path(s) lack a proven durable copy; cleaning may permanently lose work.")
        if n_conflicts:
            sd = min(sd, 39)
            sd_reasons.append(
                f"{n_conflicts} unmerged/conflicted path(s) would be destroyed by "
                f"checkout/reset; discard is not approved.")
        if n_staged:
            sd = min(sd - 30, 39)
            sd_reasons.append(
                f"{n_staged} staged change(s) are unsaved index work and would be "
                f"discarded; checkout/reset/clean are not authorized.")
        if n_modified:
            sd = min(sd - 30, 39)
            sd_reasons.append(f"{n_modified} tracked file(s) have uncommitted edits that would be discarded.")
    pending = max(len(unpushed), st.get("ahead") or 0)
    if pending:
        sd = min(sd, 39)
        unpreserved.append("unpushed_commits")
        sd_reasons.append(f"{pending} commit(s) ahead of the local upstream ref; resetting to it removes branch work.")
    if state.get("local_commits_without_upstream"):
        sd = min(sd, 39)
        sd_reasons.append("Local commits have no upstream recovery evidence; zero ahead does not mean published.")
    if state.get("ignored_count"):
        sd = min(sd, 39)
        unpreserved.append("ignored_paths")
        sd_reasons.append(f"{state['ignored_count']} ignored path(s) are outside ordinary status and vulnerable to ignored-file cleaning.")
    if state.get("index_inventory", {}).get("hidden_paths"):
        sd = 0
        unpreserved.append("status_hidden_paths")
        sd_reasons.append("Index flags can hide working-tree edits; tracked discard is not proven safe.")
    if state.get("side_branches") or st.get("detached"):
        sd = min(sd, 39)
        sd_reasons.append("Side-branch or detached work requires target-specific preservation evidence.")
    if state.get("index_locked") or state.get("active_operations"):
        sd = 0
        sd_reasons.append("Index lock or Git operation in progress; preserve its state.")

    # stash triage (#2) - stashes survive `git clean`/`checkout`, but they hide work
    summ = state.get("stash_summary", {})
    inspect_incomplete = bool(
        summ.get("unknown")
        or summ.get("uninspected")
        or summ.get("error")
        or summ.get("inspection_complete") is False
    )
    if summ.get("error") or summ.get("count"):
        sd = min(sd, 39)
        unpreserved.append("stashes")
        parts = []
        if summ.get("unmerged"):
            parts.append(f"{summ['unmerged']} unmerged (PRESERVE before dropping)")
        if summ.get("superseded"):
            parts.append(f"{summ['superseded']} superseded (already in the working tree)")
        if summ.get("empty"):
            parts.append(f"{summ['empty']} empty")
        if summ.get("unknown"):
            parts.append(f"{summ['unknown']} unknown (inspection failed)")
        if summ.get("uninspected"):
            parts.append(f"{summ['uninspected']} uninspected")
        n_txt = "?" if summ.get("count") is None else str(summ.get("count"))
        detail = "; ".join(parts) if parts else n_txt
        if summ.get("unmerged"):
            sd_reasons.append(
                f"{n_txt} stash(es) [{detail}] - {summ['unmerged']} hold work not "
                f"cleanly in the working tree; archive/apply before clearing stashes.")
        elif inspect_incomplete:
            sd_reasons.append(
                f"{n_txt} stash(es) [{detail}] - inspection is incomplete or unknown; "
                f"do not drop these stashes.")
        else:
            sd_reasons.append(
                f"{n_txt} stash(es) [{detail}] - working-tree presence is not durable recovery; "
                "retain until the selected stash has committed-copy evidence.")
    elif inspect_incomplete:
        sd = 0
        sd_reasons.append("Stash inventory is incomplete; preserve it.")
    # Backward-safe migration: old clients that only understand score >= 80 or
    # band GO must never interpret a generic snapshot as blanket deletion permission.
    sd = max(0, min(79, sd))
    sd_reasons.append("Choose an exact operation; this legacy summary never authorizes discard.")

    # topology (#3) - loud, unmissable warning if this path is not its own repo
    topo = state.get("topology", {})
    if topo.get("kind") == "tracked_inside_parent":
        sc = sd = 0
        warn = "[TOPOLOGY] " + topo.get(
            "note", "This path is tracked inside a parent repo; results reflect the parent.")
        sc_reasons.insert(0, warn)
        sd_reasons.insert(0, warn)

    return {
        "safe_commit": sc,
        "safe_commit_band": verdict_band(sc),
        "safe_commit_label": ("INDEX CHECKS PASS" if n_staged else "NOTHING STAGED - PREVIEW") if sc >= 80 else ("REVIEW BEFORE COMMIT" if sc >= 40 else "DO NOT COMMIT"),
        "safe_commit_reasons": sc_reasons,
        "safe_commit_scope": "index" if n_staged else "working_tree_preview",
        "safe_delete": sd,
        "safe_delete_band": verdict_band(sd),
        "safe_delete_label": "EXPLICIT OPERATION REQUIRED" if sd >= 40 else "DO NOT DISCARD - PRESERVE WORK",
        "safe_delete_reasons": sd_reasons,
        "safe_delete_scope": "summary_only",
        "safe_delete_authorizes_action": False,
        "unpreserved_work": unpreserved,
    }


# ----------------------------------------------------------------------------
# operation-specific safety evidence (read-only; never performs the operation)
# ----------------------------------------------------------------------------
ACTION_SCOPES = {
    "maintain_objects": "preservation-only git repack -a -d --cruft without expiration; no unreachable-object pruning or reflog expiry",
    "commit_index": "git commit of the inspected index (not -a, path arguments, or amend)",
    "stage_paths": "read-only expansion and safety assessment of requested staging pathspecs",
    "discard_tracked": "git restore --worktree -- . (from the index; no submodule recursion)",
    "clean_untracked": "git clean -fd (not -x, -X, or a second -f)",
    "clean_ignored": "git clean -fdx (not a second -f)",
    "reset_hard": "git reset --hard <resolved target OID> (no submodule recursion)",
    "drop_stash": "git stash drop <selected stash ref> with committed-copy proof",
    "create_branch": "nonforcing git switch --no-track -c <new local branch> <inspected HEAD OID>; no tree change",
    "switch_branch": "git switch --no-guess --no-overwrite-ignore --no-recurse-submodules <existing local branch>",
    "fast_forward": "on main, git -c submodule.recurse=false merge --ff-only --no-autostash --no-overwrite-ignore <resolved branch OID>",
    "delete_branch": "on main, git branch -d -- <non-current integrated local branch>; never -D",
    "retire_branch": ("on main, preserve an unintegrated local branch, its reflog-only history and any linked "
                      "worktree (exact index plus a physical payload of every file, folder and symlink) in a "
                      "self-contained local recovery set verified by an actual restore, then remove that worktree "
                      "and delete exactly refs/heads/<name> at the inspected OID. Assessment only. "
                      "No backup, restore or removal is executed by this tool."),
    "push_origin": "git push --no-force --no-follow-tags --recurse-submodules=no origin <inspected main OID>:refs/heads/main",
    "push_origin_initial": "git push --no-force --no-follow-tags --recurse-submodules=no origin <inspected main OID>:refs/heads/main; initial attempt with absent local origin/main",
}
REF_ACTIONS = ("create_branch", "switch_branch", "fast_forward", "delete_branch", "push_origin", "push_origin_initial",
               "retire_branch")
RETIREMENT_DIRNAME = "dmr-branch-retirement"
RETIREMENT_PENDING = "dmr-branch-retirement.pending"
REF_MAX_WORKTREE_ENTRIES = 200_000
STATUS_FILTER_MAX_PATHS = 200_000
STATUS_FILTER_BATCH_SIZE = 4096
REF_MAX_AGE_SECONDS = 60


def _maintenance_hazards(state: dict) -> list[str]:
    storage = state.get("object_storage") or {}
    reasons = []
    if (storage.get("complete") is not True or storage.get("errors")
            or not isinstance(storage.get("loose_count"), int)
            or not isinstance(storage.get("loose_bytes"), int)
            or storage.get("maintenance_required") is not True
            or not storage.get("inventory_fingerprint") or not storage.get("config_fingerprint")
            or not state.get("refs_fingerprint")):
        reasons.append("Complete object-storage evidence and a real maintenance backlog are required.")
    if storage.get("unsupported_reasons"):
        reasons.append("Alternate, promisor, protected-pack, or unsupported Git configuration needs a separate preservation plan.")
    if storage.get("garbage_count"):
        reasons.append("Git reports garbage files; repacking cannot safely account for them.")
    if (storage.get("gc_log") or {}).get("status") not in ("absent", "loose_unreachable_warning"):
        reasons.append("Unrecognized gc.log evidence needs inspection; do not silence it.")
    if (storage.get("pending_maintenance") or {}).get("status") != "absent":
        reasons.append("An earlier maintenance attempt has an unresolved private recovery receipt.")
    if state.get("extra_worktree_count") != 0:
        reasons.append("Shared worktree object stores require separate coordination.")
    gitdir = os.path.join(state.get("root") or "", ".git")
    try:
        if not stat.S_ISDIR(os.lstat(gitdir).st_mode):
            raise OSError("linked, bare, or symlinked Git directory")
        markers = ("HEAD.lock", "packed-refs.lock", "shallow.lock", "config.lock",
                   "gc.pid", "objects/info/alternates.lock", "objects/pack/multi-pack-index.lock")
        if any(os.path.lexists(os.path.join(gitdir, name)) for name in markers):
            reasons.append("A Git writer or maintenance lock is present.")
        def walk_error(exc):
            raise exc
        for folder in ("refs", "objects/pack", "objects"):
            location = os.path.join(gitdir, folder)
            if os.path.isdir(location):
                for directory, dirs, files in os.walk(location, onerror=walk_error):
                    _fleet_checkpoint()
                    if (any(name.endswith(".lock") for name in dirs + files)
                            or (folder == "objects" and directory == location
                                and any(name.startswith("tmp_obj") for name in files))):
                        reasons.append("A Git ref or object writer lock is present.")
                        break
    except OSError:
        reasons.append("The Git directory or writer-lock inventory is unsafe or unreadable.")
    return reasons


def _metadata_digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode()).hexdigest()


def _ref_read(repo: GitRepo, *args, **kwargs) -> str:
    out, rc, err = repo._run(*args, **kwargs)
    # Warnings such as an ignored broken ref are incomplete evidence, even at rc=0.
    # Do not relay stderr: Git configuration errors can contain remote credentials.
    if rc or err:
        raise ValueError(f"Git {args[0]} operation evidence failed or was incomplete.")
    return out


def _attribute_sources_fingerprint(repo: GitRepo) -> str:
    if any(os.environ.get(key) for key in ("GIT_ATTR_NOSYSTEM", "GIT_ATTR_SOURCE")):
        raise ValueError("Overridden attribute-source environments are not assessed.")
    paths = [_ref_read(repo, "rev-parse", "--path-format=absolute", "--git-path", "info/attributes").rstrip("\n")]
    for name in ("GIT_ATTR_SYSTEM", "GIT_ATTR_GLOBAL"):
        paths.append(_ref_read(repo, "var", name).rstrip("\n"))
    inventory = {}
    for value in paths:
        if not value:
            continue
        path = os.path.abspath(os.path.join(repo.root, value))
        if path != os.path.realpath(path):
            raise ValueError("Symlinked external attribute metadata is not assessed.")
        if not os.path.lexists(path):
            inventory[path] = "absent"
            continue
        info = os.lstat(path)
        if path == os.devnull:
            inventory[path] = "null device"
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_size > 16_000_000:
            raise ValueError("External attribute metadata is unsafe or exceeds the bounded inventory.")
        with open(path, "rb") as stream:
            raw = stream.read(info.st_size + 1)
        after = os.lstat(path)
        if len(raw) != info.st_size or any(getattr(after, key) != getattr(info, key) for key in (
                "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns", "st_dev", "st_ino")):
            raise ValueError("External attribute metadata changed during inspection.")
        inventory[path] = hashlib.sha256(raw).hexdigest()
    return _metadata_digest(inventory)


# The standard Git LFS driver exactly as `git lfs install` configures it. Only a
# driver whose every configured command matches this definition is trusted; any
# other driver, or an altered LFS command in any config scope, stays refused.
TRUSTED_FILTER_DRIVERS = {
    "lfs": {"clean": "git-lfs clean -- %f", "smudge": "git-lfs smudge -- %f",
            "process": "git-lfs filter-process"},
}


def _trusted_filter_drivers(config: str) -> set[str]:
    """Driver names from NUL-delimited `git config --list` output that are trusted."""
    commands: dict[str, list[tuple[str, str]]] = {}
    for record in config.split("\0"):
        key, separator, value = record.partition("\n")
        if not separator or not key.startswith("filter."):
            continue
        name, _, field = key[7:].rpartition(".")
        if field in ("clean", "smudge", "process"):
            commands.setdefault(name, []).append((field, value))
    return {name for name, configured in commands.items()
            if name in TRUSTED_FILTER_DRIVERS
            and all(value == TRUSTED_FILTER_DRIVERS[name][field] for field, value in configured)}


def _checkout_filter_evidence(repo: GitRepo, paths: list[str], sources: list[str],
                              trusted: frozenset[str] | set[str] = frozenset()) -> tuple[str, bool]:
    """Git attribute metadata only. Never invoke a clean/smudge/process driver.

    The boolean is true when every path is unfiltered or uses a trusted driver.
    """
    fingerprints, inactive = [], True
    for source in [None, *dict.fromkeys(sources)]:
        args = ["check-attr", "-z", "--stdin", "filter"]
        if source is not None:
            args.insert(1, "--source=" + source)
        raw = _ref_read(repo, *args, input_text="\0".join(paths) + ("\0" if paths else ""))
        fields = raw.split("\0")
        if not fields or fields[-1] != "" or len(fields) != 3 * len(paths) + 1:
            raise ValueError("Effective checkout attribute evidence is incomplete.")
        for n, path in enumerate(paths):
            row = fields[n * 3:n * 3 + 3]
            if row[:2] != [path, "filter"]:
                raise ValueError("Effective checkout attribute metadata is ambiguous.")
            inactive = inactive and (row[2] in ("unspecified", "unset") or row[2] in trusted)
        fingerprints.append(hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest())
    return _metadata_digest(fingerprints), inactive


def _status_filter_preflight(repo: GitRepo, pathspecs: list[str] | None = None,
                             visited: set[str] | None = None) -> None:
    """Refuse executable clean/process filters before status or a staging preview.

    An alternate object store does not sandbox a filter's filesystem/network I/O.
    Check effective attributes without running a driver. Status also visits
    populated submodules, so inspect their own configuration recursively.
    """
    visited = set() if visited is None else visited
    root = os.path.realpath(repo.root)
    if root in visited or len(visited) >= 128:
        raise ValueError("Recursive filter metadata exceeds the bounded inventory.")
    visited.add(root)
    _readonly_index_admission(repo)
    config = _ref_read(repo, "config", "--null", "--list")
    if config and not config.endswith("\0"):
        raise ValueError("Filter configuration metadata is incomplete.")
    drivers = set()
    for record in config.split("\0"):
        if not record:
            continue
        key, separator, value = record.partition("\n")
        if not separator:
            raise ValueError("Filter configuration metadata is malformed.")
        if key.startswith("filter.") and key.rsplit(".", 1)[-1] in ("clean", "process") and value:
            drivers.add(key[7:].rsplit(".", 1)[0])
    raw = _ref_read(repo, "ls-files", "--stage", "-z")
    if raw and not raw.endswith("\0"):
        raise ValueError("Filter index metadata is incomplete.")
    paths, submodules = set(), set()
    for entry in raw.split("\0"):
        if not entry:
            continue
        metadata, separator, path = entry.partition("\t")
        if not separator or len(metadata.split()) != 3:
            raise ValueError("Filter index metadata is malformed.")
        paths.add(path)
        if metadata.split()[0] == "160000":
            submodules.add(path)
    if pathspecs is not None:
        candidates = _ref_read(repo, "ls-files", "--cached", "--others", "--exclude-standard",
                               "-z", "--", *pathspecs)
        if candidates and not candidates.endswith("\0"):
            raise ValueError("Staging filter candidate metadata is incomplete.")
        paths.update(path for path in candidates.split("\0") if path)
    if drivers & {"unset", "unspecified"}:
        raise ValueError("Reserved filter names make read-only attribute evidence ambiguous.")
    # The standard Git LFS driver is trusted; every other active driver is refused.
    drivers -= _trusted_filter_drivers(config)
    if drivers:
        if len(paths) > STATUS_FILTER_MAX_PATHS:
            raise ValueError("Filter paths exceed the bounded inventory.")
        ordered = sorted(paths)
        # Ordinary status only needs filter metadata, not the richer bounded
        # tree/collision inventory required by reference-changing operations.
        # Cover every path in bounded requests; never sample or skip the tail.
        for offset in range(0, len(ordered), STATUS_FILTER_BATCH_SIZE):
            batch = ordered[offset:offset + STATUS_FILTER_BATCH_SIZE]
            attributes = _ref_read(repo, "check-attr", "-z", "--stdin", "filter",
                                   input_text="\0".join(batch) + "\0")
            fields = attributes.split("\0")
            if len(fields) != len(batch) * 3 + 1 or fields[-1] != "":
                raise ValueError("Effective filter metadata is incomplete.")
            for n, path in enumerate(batch):
                row = fields[n * 3:n * 3 + 3]
                if row[:2] != [path, "filter"]:
                    raise ValueError("Effective filter metadata is ambiguous.")
                if row[2] in drivers:
                    raise ValueError("Active clean/process filters are outside read-only inspection; no driver was invoked.")
    for path in submodules:
        child = os.path.join(root, path)
        if os.path.lexists(os.path.join(child, ".git")):
            _status_filter_preflight(GitRepo(child), visited=visited)


def _ref_inspection_preflight(repo: GitRepo) -> dict:
    # Status can invoke clean/process filters on dirty tracked files. Ref-operation
    # inspections refuse active filters before that read, not after a driver ran.
    attributes = _attribute_sources_fingerprint(repo)
    cfg = _ref_read(repo, "config", "--null", "--list")
    if cfg and not cfg.endswith("\0"):
        raise ValueError("Preflight configuration metadata is incomplete.")
    for record in cfg.split("\0"):
        if record:
            key, sep, _ = record.partition("\n")
            if not sep or not key or key.lower().endswith(".promisor"):
                raise ValueError("Partial/unknown inspection metadata is not assessed.")
            if key.lower().startswith(("filter.unset.", "filter.unspecified.")):
                raise ValueError("Reserved attribute-state driver names make inactive-filter evidence ambiguous.")
    head = _ref_read(repo, "rev-parse", "--verify", "HEAD^{commit}").strip()
    tree = _operation_tree(repo, head)
    raw = _ref_read(repo, "ls-files", "-z")
    if raw and not raw.endswith("\0"):
        raise ValueError("Preflight index paths are incomplete.")
    paths = sorted(set(tree) | {path for path in raw.split("\0") if path})
    if len(paths) > REF_MAX_WORKTREE_ENTRIES:
        raise ValueError("Preflight attribute paths exceed the bounded inventory.")
    fingerprint, inactive = _checkout_filter_evidence(repo, paths, [head], _trusted_filter_drivers(cfg))
    if not inactive:
        raise ValueError("Active or unresolved checkout filters are outside read-only ref inspection; no driver was invoked.")
    return {"head_oid": head, "attribute_sources_fingerprint": attributes,
            "effective_filters_fingerprint": fingerprint}


def _worktree_metadata(root: str) -> dict:
    """Bound filesystem names/types/stat data, not file contents or secret patterns."""
    entries = {}
    repo = GitRepo(root)
    ignored_dirs = {path.rstrip("/") for path in _ref_read(
        repo, "ls-files", "--others", "--ignored", "--directory", "--exclude-standard", "-z"
    ).split("\0") if path.endswith("/")}
    pending = [(root, "")]
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as children:
            for child in sorted(children, key=lambda entry: entry.name):
                if not prefix and child.name in (".git", OUTPUT_DIRNAME):
                    continue
                path = prefix + child.name
                if child.name == ".git":
                    raise ValueError("Nested repository metadata is outside this operation's scope.")
                info = child.stat(follow_symlinks=False)
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)
                        or stat.S_ISLNK(info.st_mode)):
                    raise ValueError("A working path has an unsupported filesystem type.")
                entries[path] = [info.st_mode, info.st_size, info.st_mtime_ns,
                                 info.st_ctime_ns, info.st_dev, info.st_ino]
                if len(entries) > REF_MAX_WORKTREE_ENTRIES:
                    raise ValueError("Working-path metadata exceeds the bounded operation inventory.")
                if stat.S_ISDIR(info.st_mode) and path not in ignored_dirs:
                    pending.append((child.path, path + "/"))
    return entries


def _reflog_fingerprint(gitdirs: set[str]) -> str:
    """Bind recovery metadata without publishing reflog identities/messages."""
    inventory = {}
    total = 0
    for gitdir in sorted(gitdirs):
        location = os.path.join(gitdir, "logs")
        if not os.path.lexists(location):
            continue
        if not stat.S_ISDIR(os.lstat(location).st_mode):
            raise ValueError("Reflog metadata must be an ordinary directory.")
        def walk_error(exc):
            raise exc
        for folder, dirs, files in os.walk(location, followlinks=False, onerror=walk_error):
            _fleet_checkpoint()
            for name in dirs + files:
                path = os.path.join(folder, name)
                info = os.lstat(path)
                if name.endswith(".lock") or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    raise ValueError("Recovery metadata has an unsafe type or writer lock.")
                if stat.S_ISREG(info.st_mode):
                    total += info.st_size
                    if total > 16_000_000 or len(inventory) >= REF_MAX_WORKTREE_ENTRIES:
                        raise ValueError("Recovery metadata exceeds the bounded operation inventory.")
                    with open(path, "rb") as stream:
                        raw = stream.read(info.st_size + 1)
                    after = os.lstat(path)
                    if len(raw) != info.st_size or any(getattr(after, key) != getattr(info, key) for key in (
                            "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns", "st_dev", "st_ino")):
                        raise ValueError("Reflog recovery metadata changed during inspection.")
                    inventory[path] = hashlib.sha256(raw).hexdigest()
    return _metadata_digest(inventory)


def _ref_operation_inputs(repo: GitRepo, state: dict) -> tuple[dict, dict]:
    """Reobserve the schema-2 inputs and add exact ref-operation bindings."""
    root = state.get("root")
    if (not isinstance(root, str) or root != os.path.realpath(root) or repo.toplevel() != root
            or state.get("topology", {}).get("toplevel") != root):
        raise ValueError("A canonical, actual repository root is required.")
    st, index = state.get("status") or {}, state.get("index_inventory") or {}
    if (not isinstance(state.get("read_errors"), list) or state["read_errors"]
            or state.get("index_locked") is not False or state.get("active_operations") != []
            or not isinstance(index.get("hidden_paths"), list) or index["hidden_paths"]
            or not isinstance(index.get("unmerged_paths"), list) or index["unmerged_paths"]
            or not isinstance(index.get("gitlinks"), list) or index["gitlinks"]
            or type(st.get("detached")) is not bool or state.get("has_commits") is not True):
        raise ValueError("Complete, conflict-free, visible non-submodule index/operation evidence is required.")
    for name in ("staged", "modified", "conflicts", "untracked"):
        if not isinstance(st.get(name), list):
            raise ValueError("Working-tree status evidence is incomplete.")
    if st["conflicts"]:
        raise ValueError("Unmerged work must be reconciled before a ref operation.")
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", st.get("oid") or ""):
        raise ValueError("An inspected HEAD commit is required.")
    paths = _ref_read(repo, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir").splitlines()
    if len(paths) != 2:
        raise ValueError("Git directory topology evidence is incomplete.")
    gitdir, common = map(_native_git_path, paths)
    for path in (gitdir, common):
        if path != os.path.realpath(path) or not stat.S_ISDIR(os.lstat(path).st_mode):
            raise ValueError("Git metadata directories must be ordinary canonical directories.")
    for directory in {gitdir, common}:
        for name in ("index.lock", "HEAD.lock", "packed-refs.lock", "config.lock", "shallow.lock",
                     "FETCH_HEAD.lock", "ORIG_HEAD.lock", "gc.pid"):
            if os.path.lexists(os.path.join(directory, name)):
                raise ValueError("A Git writer or ref lock is present.")
        location = os.path.join(directory, "refs")
        if os.path.lexists(location):
            if not stat.S_ISDIR(os.lstat(location).st_mode):
                raise ValueError("The loose-ref directory is unsafe.")
            def walk_error(exc):
                raise exc
            for folder, dirs, files in os.walk(location, followlinks=False, onerror=walk_error):
                _fleet_checkpoint()
                for name in dirs + files:
                    info = os.lstat(os.path.join(folder, name))
                    if name.endswith(".lock"):
                        raise ValueError("A Git ref writer lock is present.")
                    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                        raise ValueError("Loose-ref metadata contains an unsupported file type.")

    cfg = _ref_read(repo, "config", "--null", "--list")
    if cfg and not cfg.endswith("\0"):
        raise ValueError("Git configuration evidence is truncated.")
    config = {}
    for record in cfg.split("\0"):
        if record:
            key, sep, value = record.partition("\n")
            if not sep or not key:
                raise ValueError("Git configuration evidence is malformed.")
            config.setdefault(key, []).append(value)
    if any(key.lower().endswith(".promisor") or key.lower().startswith("extensions.")
           and key.lower() not in {"extensions.objectformat", "extensions.worktreeconfig"} for key in config):
        raise ValueError("Partial-clone or unsupported repository extensions are not assessed.")
    if "extensions.worktreeconfig" in config:
        if _ref_read(repo, "config", "--bool", "--get", "extensions.worktreeconfig").strip() not in {"true", "false"}:
            raise ValueError("Worktree configuration extension is not a known boolean.")
    if _ref_read(repo, "rev-parse", "--is-shallow-repository").strip() != "false":
        raise ValueError("Shallow-history operations are not assessed.")
    if any(os.environ.get(key) for key in ("GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
                                           "GIT_SHALLOW_FILE", "GIT_NO_REPLACE_OBJECTS")):
        raise ValueError("Operation evidence does not support overridden Git configuration/history inputs.")

    refs, symrefs = {}, {}
    raw = _ref_read(repo, "for-each-ref", "--format=%(refname)\t%(objectname)\t%(symref)")
    if raw and not raw.endswith("\n"):
        raise ValueError("Ref operation metadata is truncated.")
    for row in raw.splitlines():
        fields = row.split("\t")
        if (len(fields) != 3 or fields[0] in refs
                or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", fields[1])):
            raise ValueError("Ref operation metadata is malformed.")
        refs[fields[0]] = fields[1]
        if fields[2]:
            symrefs[fields[0]] = fields[2]
    if _metadata_digest(refs) != state.get("refs_fingerprint"):
        raise ValueError("Refs changed since the schema-2 inspection; refresh.")
    preflight = _ref_inspection_preflight(repo)
    if preflight != state.get("ref_inspection_preflight") or preflight["head_oid"] != st["oid"]:
        raise ValueError("Bound effective attribute/HEAD inspection inputs changed; refresh.")
    if repo.status() != st or repo.index_inventory() != index:
        raise ValueError("HEAD, working-tree status or index changed since inspection; refresh.")
    markers = repo.operation_markers()
    if any(state.get(key) != value for key, value in markers.items()):
        raise ValueError("Git operation state changed since inspection; refresh.")
    worktrees = repo.worktrees()
    if not isinstance(state.get("worktrees"), list) or worktrees != state["worktrees"] or not worktrees:
        raise ValueError("Worktree occupancy evidence is missing or changed; refresh.")
    primary = []
    for worktree in worktrees:
        if (not isinstance(worktree.get("path"), str) or not os.path.isdir(worktree["path"])
                or worktree.get("bare") or worktree.get("prunable")
                or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", worktree.get("HEAD") or "")
                or not (isinstance(worktree.get("branch"), str) or worktree.get("detached") is True)):
            raise ValueError("Worktree occupancy metadata is incomplete or stale.")
        held = worktree.get("branch")
        if held and (not held.startswith("refs/heads/") or held in symrefs or refs.get(held) != worktree["HEAD"]):
            raise ValueError("Worktree branch/ref identity is incomplete or ambiguous.")
        if os.path.realpath(worktree["path"]) == root:
            primary.append(worktree)
    if len(primary) != 1 or primary[0]["HEAD"] != st["oid"]:
        raise ValueError("The current worktree/HEAD identity is not proven.")
    head_ref = primary[0].get("branch")
    if head_ref != (None if st["detached"] else "refs/heads/" + (st.get("branch") or "")):
        raise ValueError("The symbolic HEAD and branch evidence disagree.")
    storage = repo.object_storage()
    if storage.get("complete") is not True or storage != state.get("object_storage"):
        raise ValueError("Object/configuration evidence is incomplete or changed; refresh.")
    unsupported_storage = set(storage.get("unsupported_reasons", []))
    worktree_config_only = (
        unsupported_storage == {"unsupported object-storage Git configuration"}
        and "extensions.worktreeconfig" in config
        and not any(key.lower().startswith("repack.") for key in config)
    )
    if unsupported_storage and not worktree_config_only:
        raise ValueError("Alternate/promisor/protected object storage is outside this operation's scope.")
    if hashlib.sha256(cfg.encode("utf-8", "surrogateescape")).hexdigest() != storage.get("config_fingerprint"):
        raise ValueError("Git configuration changed since inspection; refresh.")
    index_path = _ref_read(repo, "rev-parse", "--path-format=absolute", "--git-path", "index").rstrip("\n")
    index_path = _native_git_path(index_path)
    if index_path != os.path.realpath(index_path) or not stat.S_ISREG(os.lstat(index_path).st_mode):
        raise ValueError("The real index must be an ordinary canonical file.")
    with open(index_path, "rb") as stream:
        index_bytes = stream.read()
    working = _worktree_metadata(root)
    tracked = _ref_read(repo, "ls-files", "-z").split("\0")
    if any(path == OUTPUT_DIRNAME or path.startswith(OUTPUT_DIRNAME + "/") for path in tracked):
        raise ValueError("Tracked assessment-publication paths cannot be excluded from operation bindings.")
    if repo.read_errors:
        raise ValueError("A required operation metadata inventory failed.")
    inputs = {
        "root": root, "gitdir": gitdir, "common_gitdir": common,
        "engine_source_sha256": state.get("engine_source_sha256"),
        "inspection_preflight": preflight,
        "head_ref": head_ref, "head_oid": st["oid"],
        "index_fingerprint": index["fingerprint"],
        "index_file_sha256": hashlib.sha256(index_bytes).hexdigest(),
        "refs_fingerprint": state["refs_fingerprint"], "symrefs_fingerprint": _metadata_digest(symrefs),
        "reflogs_fingerprint": _reflog_fingerprint({gitdir, common}),
        "worktrees_fingerprint": _metadata_digest(worktrees),
        "worktree_fingerprint": _metadata_digest(working),
        "config_fingerprint": storage["config_fingerprint"],
        "object_inventory_fingerprint": storage["inventory_fingerprint"],
    }
    return inputs, {"refs": refs, "symrefs": symrefs, "working": working, "config": config}


def _branch_recovery_tips(repo: GitRepo, target: str) -> list[str]:
    path = _ref_read(repo, "rev-parse", "--path-format=absolute", "--git-path", "logs/" + target).rstrip("\n")
    return _reflog_file_tips(path)


def _reflog_file_tips(path: str) -> list[str]:
    if not os.path.lexists(path):
        return []
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("Selected branch recovery metadata is unsafe.")
    with open(path, "rb") as stream:
        raw = stream.read(16_000_001)
    if len(raw) > 16_000_000 or raw and not raw.endswith(b"\n"):
        raise ValueError("Selected branch recovery metadata is oversized or truncated.")
    tips = set()
    for row in raw.splitlines():
        fields = row.split(b" ", 2)
        if len(fields) != 3 or any(not re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})", oid) for oid in fields[:2]):
            raise ValueError("Selected branch recovery OID metadata is malformed.")
        tips.update(oid.decode("ascii") for oid in fields[:2] if set(oid) != {ord("0")})
    return sorted(tips)


def _operation_tree(repo: GitRepo, oid: str) -> dict:
    entries = {}
    raw = _ref_read(repo, "ls-tree", "-r", "-z", "--full-tree", oid)
    if raw and not raw.endswith("\0"):
        raise ValueError("Operation tree metadata is truncated.")
    for row in raw.split("\0"):
        if not row:
            continue
        meta, sep, path = row.partition("\t")
        fields = meta.split()
        if (not sep or len(fields) != 3 or path in entries or fields[1] != "blob"
                or fields[0] not in ("100644", "100755", "120000")
                or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", fields[2])
                or path.startswith("/") or any(p in ("", ".", "..", ".git", OUTPUT_DIRNAME) for p in path.split("/"))):
            raise ValueError("Unsupported, submodule or malformed target-tree metadata.")
        entries[path] = (fields[0], fields[2])
    return entries


def _checkout_collisions(root: str, head: dict, target: dict, working: dict) -> bool:
    for path, entry in target.items():
        if head.get(path) == entry:
            continue
        parts = path.split("/")
        # Existing HEAD leaves are proven clean before this function is used.
        # Everything else, including ignored files and symlinks, is local work.
        for n in range(1, len(parts) + 1):
            prefix = "/".join(parts[:n])
            info = working.get(prefix)
            exists = os.path.lexists(os.path.join(root, prefix))
            if not exists:
                continue
            if info is None:  # Includes case-folded filesystem aliases.
                return True
            if stat.S_ISDIR(info[0]) and os.path.lexists(os.path.join(root, prefix, ".git")):
                return True  # Never write across an opaque ignored repository boundary.
            if n == len(parts):
                if prefix not in head or stat.S_ISDIR(info[0]):
                    return True
            elif not stat.S_ISDIR(info[0]) and not (prefix in head and prefix not in target):
                return True
    return False


def _require_absent_tracking(repo: GitRepo, common_gitdir: str, tracking: str,
                             refs: dict, symrefs: dict) -> None:
    if tracking in refs or tracking in symrefs:
        raise ValueError("Initial push requires absent local origin/main; use push_origin when tracking exists.")
    # for-each-ref can omit a dangling symbolic ref. Absence must not be inferred
    # from that omission or from a malformed loose ref that Git cannot resolve.
    out, rc, err = repo._run("symbolic-ref", "-q", tracking)
    if rc != 1 or out or err or os.path.lexists(os.path.join(common_gitdir, tracking)):
        raise ValueError("Initial push requires proven absent, nonsymbolic local origin/main tracking metadata.")


def _retire_worktree_evidence(worktree: dict, primary_root: str) -> dict:
    """Bound everything a linked worktree removal would destroy. Read-only."""
    path = worktree.get("path")
    if not isinstance(path, str) or path != os.path.realpath(path) or path == primary_root:
        raise ValueError("The holding worktree path is not a canonical linked worktree.")
    if worktree.get("locked"):
        raise ValueError("A locked worktree is outside retirement support; it keeps its branch.")
    wrepo = GitRepo(path)
    if wrepo.toplevel() != path:
        raise ValueError("The holding worktree root is not proven.")
    preflight = _ref_inspection_preflight(wrepo)
    if preflight["head_oid"] != worktree.get("HEAD"):
        raise ValueError("The holding worktree HEAD changed during inspection; refresh.")
    st, index, markers = wrepo.status(), wrepo.index_inventory(), wrepo.operation_markers()
    if wrepo.read_errors or st.get("ok") is not True or st.get("complete") is not True:
        raise ValueError("The holding worktree's status or index evidence is incomplete.")
    if (st.get("conflicts") or st.get("submodules") or index.get("unmerged_paths")
            or index.get("hidden_paths") or index.get("gitlinks")):
        raise ValueError("Conflicted, submodule or status-hidden worktree work is outside retirement support.")
    if markers.get("index_locked") or markers.get("active_operations"):
        raise ValueError("The holding worktree has an index lock or an unfinished Git operation.")
    gitdir = _ref_read(wrepo, "rev-parse", "--path-format=absolute", "--git-dir").rstrip("\n")
    gitdir = _native_git_path(gitdir)
    if gitdir != os.path.realpath(gitdir) or not stat.S_ISDIR(os.lstat(gitdir).st_mode):
        raise ValueError("The holding worktree's Git directory is not ordinary.")
    index_path = os.path.join(gitdir, "index")
    index_sha = None
    if os.path.lexists(index_path):
        if not stat.S_ISREG(os.lstat(index_path).st_mode):
            raise ValueError("The holding worktree index is not an ordinary file.")
        with open(index_path, "rb") as stream:
            index_sha = hashlib.sha256(stream.read()).hexdigest()
    working = _worktree_metadata(path)
    return {
        "path": path, "gitdir": gitdir, "head_oid": worktree["HEAD"],
        "inspection_preflight": preflight,
        "status_fingerprint": _metadata_digest(st), "index_fingerprint": index.get("fingerprint"),
        "index_file_sha256": index_sha, "worktree_fingerprint": _metadata_digest(working),
        "reflogs_fingerprint": _reflog_fingerprint({gitdir}),
        "head_reflog_tips": _reflog_file_tips(os.path.join(gitdir, "logs", "HEAD")),
        "dirty": {"staged": len(st.get("staged", [])), "modified": len(st.get("modified", [])),
                  "untracked": len(st.get("untracked", []))},
    }


def _assess_ref_action(state: dict, operation: str, target: str | None,
                       expected_binding: str | None) -> tuple[list[str], dict]:
    reasons, evidence = [], {"input_binding": None, "binding_inputs": None}
    try:
        if type(state.get("schema_version")) is not int:
            raise ValueError("Schema version must be the explicit integer schema-2 value.")
        stamp = datetime.fromisoformat(state.get("generated_at") or "")
        age = (datetime.now(timezone.utc) - stamp).total_seconds() if stamp.tzinfo else -1
        if not 0 <= age <= REF_MAX_AGE_SECONDS:
            raise ValueError("Operation evidence is stale or has no timezone; refresh within 60 seconds.")
        if (not isinstance(state.get("request_id"), str)
                or not re.fullmatch(r"[A-Za-z0-9._:-]{1,256}", state["request_id"])
                or not isinstance(state.get("publication_id"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", state["publication_id"])
                or state.get("engine_source_sha256") != ENGINE_SOURCE_SHA256):
            raise ValueError("Fresh request/publication/source correlation is required.")
        if not isinstance(target, str) or not target.startswith("refs/heads/"):
            raise ValueError("Select one exact fully qualified local branch ref: refs/heads/<name>.")
        branch = target[len("refs/heads/"):]
        repo = GitRepo(state["root"])
        if (not branch or branch.startswith(("-", "refs/")) or "\0" in target
                or branch in {"HEAD", "@", "FETCH_HEAD", "ORIG_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD",
                              "REVERT_HEAD", "AUTO_MERGE", "BISECT_HEAD"}
                or re.fullmatch(r"[0-9a-fA-F]{40,64}", branch)):
            raise ValueError("The target is not an unambiguous supported local branch name.")
        _ref_read(repo, "check-ref-format", target)
        if _ref_read(repo, "check-ref-format", "--branch", branch).strip() != branch:
            raise ValueError("Git branch-name expansion is not an exact local target.")
        evidence.update(target_ref=target, branch_name=branch)
        inputs = state.get("ref_operation_inputs")
        if not isinstance(inputs, dict) or not inputs:
            raise ValueError("; ".join(state.get("ref_operation_errors") or [
                "Operation input bindings are missing; request a fresh operation-specific snapshot."]))
        current, details = _ref_operation_inputs(repo, state)
        if current != inputs:
            raise ValueError("Bound Git/worktree inputs changed since inspection; refresh.")
        refs, config = details["refs"], details["config"]
        head = inputs["head_oid"]
        target_oid = refs.get(target)
        evidence.update(resolved_target=target_oid, target_oid=target_oid,
                        retained_oid=head if operation == "delete_branch" else None)
        if target in details["symrefs"]:
            raise ValueError("Symbolic branch aliases are ambiguous operation targets.")
        commits = [w["HEAD"] for w in state["worktrees"]]
        if state["status"]["detached"] and operation != "create_branch":
            reasons.append("Retain detached HEAD on a named branch before switching away or reconciling refs.")
        if operation == "create_branch":
            if (any(ref == target or ref.startswith(target + "/") or target.startswith(ref + "/")
                    or ref.casefold() == target.casefold() for ref in refs)
                    or os.path.lexists(os.path.join(inputs["common_gitdir"], target))
                    or any(key.startswith("branch." + branch + ".") for key in config)):
                reasons.append("The new branch collides with an existing ref/namespace or branch configuration.")
            evidence["resolved_target"] = head
            evidence["target_oid"] = head
        else:
            if not target_oid:
                raise ValueError("The exact local target branch does not exist.")
            commits.append(target_oid)
            if operation in ("switch_branch", "delete_branch") and any(
                    w.get("branch") == target for w in state["worktrees"]
                    if os.path.realpath(w["path"]) != state["root"]):
                reasons.append("Another worktree holds the target branch; occupancy cannot be bypassed.")
        if operation in ("fast_forward", "delete_branch", "push_origin", "push_origin_initial", "retire_branch") and inputs["head_ref"] != "refs/heads/main":
            reasons.append("This bounded operation requires the inspected current main branch.")
        if operation in ("switch_branch", "fast_forward"):
            st = state["status"]
            if st["staged"] or st["modified"]:
                reasons.append("Switch/integration supports only a clean tracked worktree and index; preserve dirty work first.")
            before, after = _operation_tree(repo, head), _operation_tree(repo, target_oid)
            attribute_paths = sorted(before.keys() | after.keys())
            trusted = _trusted_filter_drivers(_ref_read(repo, "config", "--null", "--list"))
            attribute_fingerprint, inactive = _checkout_filter_evidence(
                repo, attribute_paths, [head, target_oid], trusted)
            evidence["checkout_attributes_fingerprint"] = attribute_fingerprint
            if not inactive:
                reasons.append("Active or unresolved checkout filters require a separate preservation assessment.")
            if _checkout_collisions(state["root"], before, after, details["working"]):
                reasons.append("The target may overwrite a local untracked/ignored path or filesystem alias.")
        if operation == "fast_forward" and config.get("branch.main.mergeoptions"):
            reasons.append("Configured main merge options are outside the exact fast-forward-only scope.")
        if operation == "delete_branch":
            recovery_tips = _branch_recovery_tips(repo, target)
            commits.extend(recovery_tips)
            evidence["recovery_tip_count"] = len(recovery_tips)
            if target == inputs["head_ref"]:
                reasons.append("The current branch cannot be deleted.")
            upstream = _ref_read(repo, "for-each-ref", "--format=%(upstream)", target).rstrip("\n")
            evidence["upstream_ref"] = upstream or None
            configured = any(key in config for key in ("branch." + branch + ".remote", "branch." + branch + ".merge"))
            if configured and not upstream:
                reasons.append("The branch's configured deletion upstream is unresolved.")
            if upstream:
                if upstream not in refs or upstream in details["symrefs"]:
                    raise ValueError("The deletion upstream is not an exact known local ref.")
                commits.append(refs[upstream])
        if operation == "retire_branch":
            if target in (inputs["head_ref"], "refs/heads/main"):
                reasons.append("The current or main branch cannot be retired.")
            if (state.get("branch_retirement") or {}).get("pending") != "absent":
                reasons.append("An earlier branch retirement is unfinished or unreadable; "
                               "recover the interrupted operation using its original recovery procedure first.")
            branch_tips = _branch_recovery_tips(repo, target)
            holders = [w for w in state["worktrees"] if w.get("branch") == target]
            plan = {"branch_reflog_tips": branch_tips, "worktree": None,
                    "branch_config_keys": sorted(k for k in config if k.startswith("branch." + branch + "."))}
            if any(os.path.realpath(w["path"]) == state["root"] for w in holders):
                reasons.append("The primary checkout holds the target branch.")
            elif len(holders) > 1:
                reasons.append("More than one worktree claims the target branch.")
            elif holders:
                plan["worktree"] = _retire_worktree_evidence(holders[0], state["root"])
            worktree_tips = plan["worktree"]["head_reflog_tips"] if plan["worktree"] else []
            commits.extend(branch_tips + worktree_tips)
            evidence.update(retirement_plan=plan,
                            preserve_commits=sorted({target_oid, *branch_tips, *worktree_tips}),
                            recovery_tip_count=len(branch_tips))
        if operation in ("push_origin", "push_origin_initial"):
            if target != "refs/heads/main" or target_oid != head:
                reasons.append("Only the inspected main tip may be pushed to origin/main.")
            fetch = _ref_read(repo, "remote", "get-url", "--all", "origin").splitlines()
            push = _ref_read(repo, "remote", "get-url", "--push", "--all", "origin").splitlines()
            if len(fetch) != 1 or push != fetch or not fetch[0]:
                raise ValueError("Exactly one existing origin destination matching its fetch URL is required.")
            url = fetch[0]
            scheme = re.match(r"^([a-z][a-z0-9+.-]*)://", url, re.I)
            if (scheme and scheme[1].lower() not in ("https", "http", "ssh", "git", "file")
                    or not scheme and ("::" in url or url.startswith("-") or any(c.isspace() for c in url))):
                raise ValueError("The existing origin uses an unsupported transport form.")
            if any(v.lower() not in ("false", "no", "off", "0") for v in config.get("remote.origin.mirror", [])):
                reasons.append("Mirror push configuration is outside the single nonforcing ref scope.")
            if any(v not in ("main", "main:main", "refs/heads/main:refs/heads/main")
                   for v in config.get("remote.origin.push", [])):
                reasons.append("Broad or forcing configured origin push refspecs are not assessed.")
            tracking = "refs/remotes/origin/main"
            mappings = config.get("remote.origin.fetch", [])
            supported = ("refs/heads/*:refs/remotes/origin/*", "refs/heads/main:refs/remotes/origin/main")
            if len(mappings) != 1 or mappings[0].removeprefix("+") not in supported:
                raise ValueError("The existing origin must have one unambiguous main-to-origin/main tracking mapping.")
            remote_oid = refs.get(tracking)
            if operation == "push_origin_initial":
                _require_absent_tracking(repo, inputs["common_gitdir"], tracking, refs, details["symrefs"])
                evidence.update(tracking_state="ABSENT_LOCAL_REF", initial_push_attempt=True)
            else:
                if not remote_oid or tracking in details["symrefs"]:
                    raise ValueError("Exact existing origin/main local tracking commit evidence is required; no live remote state is inferred.")
                commits.append(remote_oid)
            evidence.update(remote="origin", destination_ref="refs/heads/main", tracking_ref=tracking,
                            origin_main_oid=remote_oid, remote_verification="LOCAL_TRACKING_REFS_ONLY",
                            remote_verified=False, origin_url_sha256=hashlib.sha256(url.encode("utf-8", "surrogateescape")).hexdigest())
        unique = sorted(set(commits))
        objects = _ref_read(repo, "cat-file", "--batch-check=%(objectname) %(objecttype)",
                            input_text="\n".join(unique) + "\n").splitlines()
        if objects != [oid + " commit" for oid in unique]:
            raise ValueError("All inspected history tips must be complete commit objects.")
        if operation == "retire_branch" and inputs["head_ref"] == "refs/heads/main" and target_oid:
            ahead_raw = _ref_read(repo, "rev-list", "--count", f"{head}..{target_oid}").strip()
            if not ahead_raw.isdigit():
                raise ValueError("Could not count target branch commits not in main.")
            extra_tips = [oid for oid in evidence["preserve_commits"] if oid != target_oid]
            reflog_not_in_main = 0
            if extra_tips:
                extra_raw = _ref_read(repo, "rev-list", "--count", *extra_tips, f"^{head}", f"^{target_oid}").strip()
                if not extra_raw.isdigit():
                    raise ValueError("Could not count reflog-only branch commits not in main.")
                reflog_not_in_main = int(extra_raw)
            wt = (evidence.get("retirement_plan") or {}).get("worktree")
            if wt:
                dirty = wt.get("dirty") or {}
                staged = int(dirty.get("staged", 0))
                modified = int(dirty.get("modified", 0))
                untracked = int(dirty.get("untracked", 0))
                total_unsaved = staged + modified + untracked
                unsaved = {
                    "present": total_unsaved > 0, "worktree_path": wt.get("path"),
                    "staged": staged, "modified": modified, "untracked": untracked, "total": total_unsaved,
                }
            else:
                unsaved = {
                    "present": False, "worktree_path": None,
                    "staged": 0, "modified": 0, "untracked": 0, "total": 0,
                }
            evidence.update(
                commits_not_in_main=int(ahead_raw),
                reflog_commits_not_in_main=reflog_not_in_main,
                unsaved_changes=unsaved,
            )
        def ancestor(base, tip, reason):
            _, rc, err = repo._run("merge-base", "--is-ancestor", base, tip)
            if rc == 1 and not err:
                reasons.append(reason)
            elif rc or err:
                raise ValueError("Required ancestry evidence failed; no integration/publication is inferred.")
        if operation == "fast_forward":
            ancestor(head, target_oid, "The target is not a fast-forward of the inspected HEAD; divergence/rewind is blocked.")
        elif operation == "delete_branch":
            ancestor(target_oid, head, "The branch history is not proven reachable from retained main.")
            for tip in recovery_tips:
                ancestor(tip, head, "Selected branch reflog recovery history is not reachable from retained main; preserve it.")
            if evidence.get("upstream_ref"):
                ancestor(target_oid, refs[evidence["upstream_ref"]], "Nonforcing git branch -d would reject the configured upstream; preserve the branch.")
        elif operation == "push_origin":
            ancestor(evidence["origin_main_oid"], head, "Main does not fast-forward the local origin/main tracking tip; nonforcing push is unproven.")
        final, final_details = _ref_operation_inputs(repo, state)
        if final != inputs:
            raise ValueError("Operation inputs changed during target inspection; refresh.")
        if operation == "retire_branch" and evidence["retirement_plan"]["worktree"]:
            holder = next(w for w in state["worktrees"] if w.get("branch") == target)
            if _retire_worktree_evidence(holder, state["root"]) != evidence["retirement_plan"]["worktree"]:
                raise ValueError("The holding worktree changed during inspection; refresh.")
        if operation == "push_origin_initial":
            _require_absent_tracking(repo, inputs["common_gitdir"], tracking,
                                     final_details["refs"], final_details["symrefs"])
        binding = "sha256:" + _metadata_digest({
            "operation": operation, "target": target, "inputs": inputs,
            "checkout_attributes_fingerprint": evidence.get("checkout_attributes_fingerprint"),
            **({"retirement_plan": evidence.get("retirement_plan"),
                "preserve_commits": evidence.get("preserve_commits")} if operation == "retire_branch" else {}),
        })
        evidence.update(input_binding=binding, binding_inputs=inputs,
                        refs_fingerprint=inputs["refs_fingerprint"], config_fingerprint=inputs["config_fingerprint"],
                        worktree_fingerprint=inputs["worktree_fingerprint"], request_id=state["request_id"],
                        generated_at=state["generated_at"])
        if expected_binding is not None and (not isinstance(expected_binding, str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_binding) or expected_binding != binding):
            reasons.append("Expected operation binding is malformed or stale; no action is approved.")
    except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
        reasons.append(str(exc))
    return reasons, evidence


def assess_action(state: dict, operation: str | None, target: str | None = None,
                  expected_binding: str | None = None) -> dict:
    """Hard preservation predicates. A summary score is never action approval."""
    st = state.get("status") if isinstance(state.get("status"), dict) else {}
    index = state.get("index_inventory") if isinstance(state.get("index_inventory"), dict) else {}
    topology = state.get("topology") if isinstance(state.get("topology"), dict) else {}
    storage = state.get("object_storage") if isinstance(state.get("object_storage"), dict) else {}
    reasons = []
    resolved_target = None
    evidence = {}
    if state.get("path_defaulted"):
        reasons.append("A default-path read is diagnostic only. Supply the repository path explicitly.")
    if operation not in ACTION_SCOPES:
        reasons.append("An explicit supported operation is required; no blanket discard approval exists.")
    if (state.get("schema_version") != SCHEMA_VERSION or state.get("is_repo") is not True
            or state.get("read_complete") is not True or state.get("read_errors")
            or st.get("ok") is not True or st.get("complete") is not True):
        reasons.append("Required Git evidence is missing, failed, or incomplete.")
    if topology.get("kind") != "own_repo":
        reasons.append("Request the actual repository root; this path has ambiguous action scope.")
    if operation in REF_ACTIONS and any(not isinstance(state.get(key), dict) for key in (
            "status", "index_inventory", "topology", "object_storage")):
        reasons.append("Required schema-2 operation metadata has an invalid type.")
    if state.get("index_locked") or (state.get("active_operations") and not (
            operation == "commit_index" and resolved_merge_commit(state))):
        reasons.append("An index lock or unfinished Git operation requires reconciliation first.")
    if operation not in ("reset_hard", "drop_stash", *REF_ACTIONS) and target is not None:
        reasons.append("This operation does not accept a target.")
    if expected_binding is not None and operation not in REF_ACTIONS:
        reasons.append("Expected bindings are supported only for exact branch/integration/origin-push assessments.")
    if not reasons:
        hidden = index.get("hidden_paths")
        if operation in REF_ACTIONS:
            ref_reasons, evidence = _assess_ref_action(state, operation, target, expected_binding)
            reasons.extend(ref_reasons)
            resolved_target = evidence.get("resolved_target")
        elif operation == "maintain_objects":
            reasons.extend(_maintenance_hazards(state))
        elif operation == "commit_index":
            scores = state.get("scores") or {}
            # A verified, fully resolved merge may record history with no content change.
            if not st.get("staged") and not (state.get("active_operations") and resolved_merge_commit(state)):
                reasons.append("No staged changes; this is a preview, not a commit approval.")
            if scores.get("safe_commit_band") != "GO" or scores.get("safe_commit", 0) < 80:
                reasons.extend(scores.get("safe_commit_reasons") or ["Commit hazards require review."])
        elif operation in ("clean_untracked", "clean_ignored"):
            if state.get("untracked_inventory") or st.get("untracked"):
                reasons.append("Untracked paths have no proven durable copy, regardless of names or extensions.")
            if operation == "clean_ignored" and state.get("ignored_count"):
                reasons.append("Ignored paths have no proven durable copy; ignored does not mean disposable.")
        elif operation == "discard_tracked":
            if st.get("modified") or st.get("conflicts") or hidden:
                reasons.append("Working-tree edits, conflicts, or status-hidden paths would not be safely preserved.")
        elif operation == "reset_hard":
            if not target:
                reasons.append("Reset requires an explicit target; a clean tree says nothing about another commit.")
            elif not state.get("has_commits"):
                reasons.append("No current HEAD commit to compare with the target.")
            else:
                repo = GitRepo(state["root"])
                out, rc, _ = repo._run("rev-parse", "--verify", "--end-of-options", target + "^{commit}")
                if rc or not re.fullmatch(r"[0-9a-f]{40,64}", out.strip()):
                    reasons.append("Reset target cannot be resolved to a commit.")
                else:
                    resolved_target = out.strip()
                    _, ancestor_rc, _ = repo._run("merge-base", "--is-ancestor", st["oid"], resolved_target)
                    if ancestor_rc:
                        reasons.append("The target does not preserve current HEAD ancestry, or ancestry could not be proven.")
                    if resolved_target != st["oid"] and (state.get("untracked_inventory") or st.get("untracked") or state.get("ignored_count")):
                        reasons.append("A different target may overwrite untracked/ignored paths; collision-free recovery is unproven.")
                    current, current_rc, _ = repo._run("rev-parse", "--verify", "HEAD")
                    if current_rc or current.strip() != st["oid"]:
                        reasons.append("HEAD changed during target inspection; refresh.")
            if st.get("staged") or st.get("modified") or st.get("conflicts") or hidden:
                reasons.append("Reset would discard index/worktree changes or status-hidden work.")
        elif operation == "drop_stash":
            proof = stash_committed_copy(state, target)
            resolved_target = proof.get("stash_oid")
            if not proof["safe"]:
                reasons.extend(proof["reasons"])
    safe = not reasons
    if safe and operation == "retire_branch":
        commits_out = int(evidence.get("commits_not_in_main", 0))
        reflog_out = int(evidence.get("reflog_commits_not_in_main", 0))
        c_word = "commit" if commits_out == 1 else "commits"
        r_word = "commit" if reflog_out == 1 else "commits"
        if commits_out > 0:
            extra_reflog = f" Plus {reflog_out} reflog-only {r_word} not in main." if reflog_out else ""
            commit_msg = (
                f"Retirement assessment only, verified recovery required (NOT merged into main): "
                f"{commits_out} {c_word} on this branch {'is' if commits_out == 1 else 'are'} not in main.{extra_reflog}"
            )
        elif reflog_out > 0:
            commit_msg = (
                f"Retirement assessment only, verified recovery required: 0 branch-tip commits are not in main, "
                f"plus {reflog_out} reflog-only {r_word} not in main."
            )
        else:
            commit_msg = (
                "Retirement assessment only, verified recovery required: 0 commits on this branch are not in main."
            )
        unsaved = evidence.get("unsaved_changes") or {}
        if unsaved.get("present"):
            parts = [f"{unsaved[k]} {k}" for k in ("staged", "modified", "untracked") if unsaved.get(k)]
            unsaved_msg = (
                f"Unsaved-to-Git changes in holding worktree ({unsaved['total']} total: {', '.join(parts)}) "
                f"- not committed to Git."
            )
        elif unsaved.get("worktree_path"):
            unsaved_msg = "Unsaved-to-Git changes: none in holding worktree."
        else:
            unsaved_msg = "Unsaved-to-Git changes: none (no linked worktree holds this branch)."
        action_reasons = [commit_msg, unsaved_msg]
    else:
        action_reasons = reasons or ["No detected data-loss hazard within this exact operation's scope."]
    return {
        "operation": operation, "target": target, "resolved_target": resolved_target,
        "scope": ACTION_SCOPES.get(operation, "unsupported or unspecified"),
        "safe": safe, "decision": "ALLOW" if safe else "BLOCK",
        "reasons": action_reasons,
        "root": state.get("root"), "head_oid": st.get("oid"),
        "index_fingerprint": index.get("fingerprint"),
        "refs_fingerprint": state.get("refs_fingerprint") if operation == "maintain_objects" else None,
        "object_inventory_fingerprint": storage.get("inventory_fingerprint") if operation == "maintain_objects" else None,
        "config_fingerprint": storage.get("config_fingerprint") if operation == "maintain_objects" else None,
        "gc_log": storage.get("gc_log") if operation == "maintain_objects" else None,
        "pending_maintenance": storage.get("pending_maintenance") if operation == "maintain_objects" else None,
        "merge_parents": state.get("merge_parents", []) if operation == "commit_index" else [],
        "publication_id": state.get("publication_id"),
        "limits": "Snapshot evidence, not execution authorization, a backup, a secret scan, or protection against future concurrent writes.",
        **evidence,
    }


def requested_action(state: dict, operation: str, target: str | None = None,
                     expected_binding: str | None = None) -> dict:
    action = assess_action(state, operation, target, expected_binding)
    state.setdefault("actions", {})[operation] = action
    state["requested_action"] = action
    return state



def _absolute_git_path(repo: GitRepo, name: str) -> str:
    out, rc, err = repo._run("rev-parse", "--git-path", name)
    if rc or not out.strip():
        raise RuntimeError(err.strip() or f"could not resolve Git path {name}")
    value = out.strip()
    if not os.path.isabs(value):
        value = os.path.join(repo.root, value)
    return os.path.realpath(value)


def _index_entries(repo: GitRepo) -> dict[str, tuple[str, str, str]]:
    out, rc, err = repo._run("ls-files", "--stage", "-z")
    if rc:
        raise RuntimeError(err.strip() or "could not read index entries")
    if out and not out.endswith("\0"):
        raise RuntimeError("incomplete index entry metadata")
    entries = {}
    seen = set()
    for row in out.split("\0"):
        if not row:
            continue
        meta, sep, path = row.partition("\t")
        fields = meta.split()
        if (not sep or len(fields) != 3 or not path or os.path.isabs(path)
                or any(part in ("", ".", "..") for part in path.split("/"))
                or fields[0] not in ("100644", "100755", "120000", "160000")
                or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", fields[1])
                or fields[2] not in ("0", "1", "2", "3") or (path, fields[2]) in seen):
            raise RuntimeError("malformed index entry")
        seen.add((path, fields[2]))
        entries[path] = (fields[0], fields[1], fields[2])
    return entries


def _index_fingerprint(repo: GitRepo) -> str:
    out, rc, err = repo._run("ls-files", "--stage", "-v", "-z")
    if rc:
        raise RuntimeError(err.strip() or "could not fingerprint index")
    if out and not out.endswith("\0"):
        raise RuntimeError("incomplete index fingerprint metadata")
    return hashlib.sha256(out.encode("utf-8", "surrogateescape")).hexdigest()


def _head_oid(repo: GitRepo) -> str | None:
    out, rc, _ = repo._run("rev-parse", "--verify", "HEAD")
    value = out.strip()
    return value if rc == 0 and re.fullmatch(r"[0-9a-f]{40,64}", value) else None


def _environment_matches(key: str, value: str, expected: str) -> bool:
    if key == "GIT_ALTERNATE_OBJECT_DIRECTORIES":
        return value == expected
    return os.path.normcase(os.path.realpath(value)) == os.path.normcase(os.path.realpath(expected))


def _reported_stage_pathspec(value: object) -> str:
    if not isinstance(value, str):
        return "<non-text pathspec>"
    try:
        encoded = value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return "<unencodable pathspec>"
    if len(encoded) <= STAGE_MAX_PATH_BYTES:
        return value
    digest = hashlib.sha256(encoded).hexdigest()
    return f"<oversized pathspec bytes={len(encoded)} sha256:{digest}>"


def _stage_result(state: dict, action: dict) -> dict:
    # The result names its own publication; retain original-input lineage too.
    action = {**action, "publication_id": state.get("publication_id")}
    state.setdefault("actions", {})["stage_paths"] = action
    state["requested_action"] = action
    return state


def _readonly_index_admission(repo: GitRepo) -> None:
    # Reading a split index can freshen a shared index in the real Git directory.
    # Refuse it before build_state or any index-reading command. Retained shared
    # metadata is deliberately conservative evidence, not proof it is active.
    setting, code, error = repo._run("config", "--bool", "--get", "core.splitIndex")
    if code not in (0, 1) or (code == 0 and setting.strip() != "false") or (code == 1 and setting):
        raise RuntimeError("Split-index configuration is enabled or unreadable; read-only inspection is not admitted.")
    index_path = _absolute_git_path(repo, "index")
    with os.scandir(os.path.dirname(index_path)) as entries:
        for count, entry in enumerate(entries):
            if count >= STAGE_MAX_METADATA_ENTRIES:
                raise RuntimeError("Index-directory metadata exceeds the bounded read-only admission inventory.")
            if entry.name.startswith("sharedindex."):
                raise RuntimeError("Retained shared-index metadata is outside read-only inspection isolation; preserve it for separate review.")


def _stage_storage_admission(repo: GitRepo) -> None:
    # Keep the staging admission entrypoint while sharing the read-side boundary.
    _readonly_index_admission(repo)


def stage_paths_state(root: str, pathspecs: list[str], quick: bool = True,
                      request_id: str | None = None) -> dict:
    """Assess a candidate index without executing the resulting staging manifest."""
    root = os.path.realpath(os.path.abspath(root))
    real_state = {
        "version": VERSION, "schema_version": SCHEMA_VERSION, "root": root,
        "request_id": request_id, "publication_id": os.urandom(16).hex(),
        "is_repo": False, "read_complete": False,
        "read_errors": ["Staging request was not admitted for repository inspection."],
        "actions": {},
    }
    valid_sequence = isinstance(pathspecs, (list, tuple))
    requested = pathspecs if valid_sequence else []
    base_action = {
        "operation": "stage_paths", "target": None, "resolved_target": None,
        "scope": ACTION_SCOPES["stage_paths"], "safe": False, "decision": "BLOCK",
        "reasons": [], "root": root, "head_oid": None, "index_fingerprint": None,
        "baseline_publication_id": None,
        "limits": (
            "Read-only simulation in an isolated index/object directory. "
            "The manifest is not execution authorization and does not lock future writers."
        ),
        "requested_pathspecs": [_reported_stage_pathspec(value)
                                for value in requested[:STAGE_MAX_REPORTED_PATHS]],
        "requested_pathspecs_truncated": max(0, len(requested) - STAGE_MAX_REPORTED_PATHS),
        "manifest": [], "manifest_digest": None, "candidate_count": 0, "candidate_bytes": 0,
    }
    reasons = []
    if not valid_sequence or not requested:
        reasons.append("At least one staging pathspec in a list or tuple is required.")
    if len(requested) > STAGE_MAX_REQUEST_PATHS:
        reasons.append(f"Staging request exceeds the implementation ceiling of {STAGE_MAX_REQUEST_PATHS} pathspecs.")
    else:
        for pathspec in requested:
            if not isinstance(pathspec, str) or not pathspec or "\0" in pathspec:
                reasons.append("Every staging pathspec must be non-empty bounded text.")
                continue
            try:
                encoded = pathspec.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:
                reasons.append("Staging pathspec cannot be represented as filesystem bytes.")
                continue
            if len(encoded) > STAGE_MAX_PATH_BYTES:
                reasons.append(f"Staging pathspec exceeds the implementation ceiling of {STAGE_MAX_PATH_BYTES} bytes "
                               f"(sha256:{hashlib.sha256(encoded).hexdigest()}).")
                continue
            windows_path = pathlib.PureWindowsPath(pathspec)
            if windows_path.root or windows_path.drive:
                reasons.append(f"Absolute staging pathspec is not supported: {pathspec!r}.")
            if pathspec.startswith("-"):
                reasons.append(f"Staging options are not pathspecs: {pathspec!r}.")
    if reasons:
        base_action["reasons"] = list(dict.fromkeys(reasons))
        return _stage_result(real_state, base_action)
    try:
        real_repo = GitRepo(root)
        _stage_storage_admission(real_repo)
        real_state = build_state(real_repo, {"quick": quick, "request_id": request_id})
        base_action.update(
            head_oid=(real_state.get("status") or {}).get("oid") if real_state.get("has_commits") else None,
            index_fingerprint=(real_state.get("index_inventory") or {}).get("fingerprint"),
            baseline_publication_id=real_state.get("publication_id"),
        )
        if (real_state.get("read_complete") is not True or real_state.get("read_errors")
                or real_state.get("is_repo") is not True
                or (real_state.get("topology") or {}).get("kind") != "own_repo"
                or real_state.get("root") != root):
            raise RuntimeError("A complete read of the actual repository root is required for staging preview.")
        return _stage_paths_preview(real_repo, real_state, base_action, list(requested), quick, request_id)
    except (OSError, ValueError, RuntimeError) as exc:
        base_action["reasons"] = [str(exc) or "Staging preview failed before a complete result."]
        return _stage_result(real_state, base_action)


def _stage_paths_preview(real_repo: GitRepo, real_state: dict, base_action: dict,
                         pathspecs: list[str], quick: bool, request_id: str | None) -> dict:
    root = real_repo.root
    _status_filter_preflight(real_repo, pathspecs)
    real_index = _absolute_git_path(real_repo, "index")
    real_objects = _absolute_git_path(real_repo, "objects")
    before_entries = _index_entries(real_repo)
    before_fingerprint = _index_fingerprint(real_repo)
    before_head = _head_oid(real_repo)
    if (before_fingerprint != base_action["index_fingerprint"]
            or before_head != base_action["head_oid"]):
        raise RuntimeError("The real index or HEAD changed after the baseline inspection; refresh.")

    with tempfile.TemporaryDirectory(prefix="gitreal-stage-") as temp:
        temp_index = os.path.join(temp, "index")
        temp_objects = os.path.join(temp, "objects")
        temp_hooks = os.path.join(temp, "hooks")
        os.makedirs(temp_objects, mode=0o700)
        os.makedirs(temp_hooks, mode=0o700)
        if os.path.isfile(real_index):
            shutil.copy2(real_index, temp_index)

        # Never give the object-writing phase an alternate pointing at real objects:
        # Git may freshen matching alternate objects. Each repo instance owns its
        # effective environment; another caller never sees temporary process globals.
        environment = dict(os.environ)
        for key in ("GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
            environment.pop(key, None)
        write_environment = {**environment, "GIT_INDEX_FILE": temp_index, "GIT_OBJECT_DIRECTORY": temp_objects}
        read_environment = {**environment, "GIT_INDEX_FILE": temp_index,
                            "GIT_OBJECT_DIRECTORY": real_objects,
                            "GIT_ALTERNATE_OBJECT_DIRECTORIES": temp_objects}
        sim_repo = GitRepo(root, git_environment=write_environment)
        if (_index_fingerprint(sim_repo) != before_fingerprint
                or _index_fingerprint(real_repo) != before_fingerprint
                or _head_oid(real_repo) != before_head):
            raise RuntimeError("The copied candidate does not match the inspected index/HEAD; refresh.")
        _, add_rc, add_err = sim_repo._run("-c", "core.hooksPath=" + temp_hooks,
                                         "-c", "core.splitIndex=false", "add", "--", *pathspecs, timeout=120)
        if add_rc:
            raise RuntimeError("Git could not expand the requested pathspecs in the isolated staging simulation: "
                               + (add_err.strip() or f"exit {add_rc}"))

        # Only read operations follow. Both old and candidate objects are visible.
        sim_repo.git_environment = dict(read_environment)
        sim_state = build_state(sim_repo, {
            "quick": quick, "request_id": request_id,
            "_allowed_git_environment": {key: read_environment[key] for key in
                                         ("GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES")},
        })
        after_entries = _index_entries(sim_repo)
        after_fingerprint = _index_fingerprint(sim_repo)
        if (after_fingerprint != (sim_state.get("index_inventory") or {}).get("fingerprint")
                or (sim_state.get("status") or {}).get("oid") != (real_state.get("status") or {}).get("oid")):
            raise RuntimeError("Candidate index or HEAD changed after its inspection; refresh.")
        changed_paths = sorted(path for path in set(before_entries) | set(after_entries)
                               if before_entries.get(path) != after_entries.get(path))
        if len(changed_paths) > STAGE_MAX_MANIFEST_ENTRIES:
            base_action.update(candidate_count=len(changed_paths), reasons=[
                f"Expanded staging manifest exceeds the implementation ceiling of {STAGE_MAX_MANIFEST_ENTRIES} entries."])
            return _stage_result(sim_state, base_action)
        oversized_paths = [path for path in changed_paths
                           if len(path.encode("utf-8", "surrogateescape")) > STAGE_MAX_PATH_BYTES]
        if oversized_paths:
            base_action.update(candidate_count=len(changed_paths), reasons=[
                f"{len(oversized_paths)} expanded path(s) exceed the {STAGE_MAX_PATH_BYTES}-byte implementation ceiling."])
            return _stage_result(sim_state, base_action)
        status_by_path = {item.get("path"): item for item in
                          (sim_state.get("status") or {}).get("staged", []) if item.get("path")}
        manifest, total_bytes = [], 0
        for path in changed_paths:
            entry = after_entries.get(path)
            status_item = status_by_path.get(path, {})
            if entry is None:
                manifest.append({"path": path, "kind": "delete", "mode": None,
                                 "oid": None, "index_status": status_item.get("x") or "D"})
                continue
            mode, oid, stage = entry
            size_out, size_rc, _ = sim_repo._run("cat-file", "-s", oid)
            if size_rc or not re.fullmatch(r"[0-9]+", size_out.strip()):
                raise RuntimeError("Candidate object size is missing or malformed; no complete manifest is available.")
            size = int(size_out.strip())
            total_bytes += size
            manifest.append({"path": path, "kind": "gitlink" if mode == "160000" else "blob",
                             "mode": mode, "oid": oid, "stage": stage, "size": size,
                             "index_status": status_item.get("x")})

        # Detect observed changes within this preview; this is not a future-writer lock.
        if (_index_fingerprint(real_repo) != before_fingerprint or _head_oid(real_repo) != before_head
                or _index_fingerprint(sim_repo) != after_fingerprint):
            raise RuntimeError("The real or candidate index/HEAD changed during staging preview; refresh.")
        canonical_manifest = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        commit_action = assess_action(sim_state, "commit_index")
        action_reasons = [] if commit_action.get("safe") is True and commit_action.get("decision") == "ALLOW" else list(
            commit_action.get("reasons") or ["The simulated commit-index decision is not an explicit ALLOW."])
        if not manifest:
            action_reasons.append("The requested pathspecs produce no index change.")
        synthetic_roots = (".cache/", ".config/", ".local/", ".npm/", "go/")
        synthetic = [item["path"] for item in manifest if item["path"] in {p[:-1] for p in synthetic_roots}
                     or item["path"].startswith(synthetic_roots)]
        if synthetic:
            action_reasons.append(f"{len(synthetic)} candidate path(s) are synthetic HOME/cache state and must not enter Git.")
        gitlinks = [item["path"] for item in manifest if item["kind"] == "gitlink"]
        if gitlinks:
            action_reasons.append(f"{len(gitlinks)} candidate gitlink(s) cross repository ownership; stage in their own repositories.")
        action_reasons = list(dict.fromkeys(action_reasons))
        action = {**base_action, "safe": not action_reasons,
                  "decision": "ALLOW" if not action_reasons else "BLOCK",
                  "reasons": action_reasons or ["The isolated candidate index passes GIT_REAL's commit-index preservation checks."],
                  "head_oid": before_head, "index_fingerprint": before_fingerprint,
                  "candidate_index_fingerprint": after_fingerprint, "manifest": manifest,
                  "manifest_digest": "sha256:" + hashlib.sha256(canonical_manifest).hexdigest(),
                  "candidate_count": len(manifest), "candidate_bytes": total_bytes,
                  "simulated_commit_action": commit_action, "simulation_object_directory": "isolated-temporary"}
        return _stage_result(sim_state, action)


def stash_committed_copy(state: dict, target: str | None) -> dict:
    """Prove selected stash deltas are durably present in the current branch.

    Compare tree metadata (mode + blob IDs), never scan content. Both the saved
    index and working tree matter, as does the optional untracked parent. A
    merely reverse-applicable patch or a working-tree copy proves nothing here.
    """
    reasons = []
    st = state.get("status") or {}
    if not target or not re.fullmatch(r"stash@\{[0-9]+\}", target):
        return {"safe": False, "reasons": ["Select one exact stash ref; blanket clearing is not supported."]}
    if not state.get("has_commits") or st.get("detached") or not st.get("branch"):
        return {"safe": False, "reasons": ["A retained current branch commit is required for stash recovery proof."]}
    repo = GitRepo(state["root"])
    out, rc, _ = repo._required("rev-parse", "--verify", "--end-of-options", target + "^{commit}")
    stash_oid = out.strip()
    if rc or not re.fullmatch(r"[0-9a-f]{40,64}", stash_oid):
        return {"safe": False, "reasons": ["Selected stash cannot be resolved."]}
    out, rc, _ = repo._required("rev-list", "--parents", "-n", "1", stash_oid)
    parents = out.split()[1:]
    if rc or len(parents) not in (2, 3):
        return {"safe": False, "reasons": ["Selected object has no verified stash parent structure."]}
    # A reflog entry can point at a crafted merge, not a canonical Git stash.
    # Inspect raw commit headers: rev-list alone can conceal side ancestry.
    def raw_parents(oid):
        raw, code, _ = repo._required("cat-file", "-p", oid)
        if code:
            return None
        header = raw.partition("\n\n")[0]
        return [line[7:] for line in header.splitlines() if line.startswith("parent ")]

    if raw_parents(stash_oid) != parents or raw_parents(parents[1]) != [parents[0]]:
        return {"safe": False, "reasons": ["Noncanonical stash/index ancestry may retain additional work; preserve it."]}
    if len(parents) == 3 and raw_parents(parents[2]) != []:
        return {"safe": False, "reasons": ["Noncanonical untracked-parent ancestry must be preserved."]}
    _, rc, _ = repo._run("merge-base", "--is-ancestor", parents[0], st["oid"])
    if rc:
        reasons.append("The stash base is not proven retained in current branch history.")

    def tree(oid):
        out, rc, _ = repo._required("ls-tree", "-r", "-z", "--full-tree", oid)
        entries = {}
        for row in out.split("\0") if not rc else []:
            if not row:
                continue
            meta, sep, path = row.partition("\t")
            fields = meta.split()
            if not sep or len(fields) != 3:
                repo.read_errors.append("Malformed stash tree metadata")
                continue
            entries[path] = (fields[0], fields[1], fields[2])
        return entries

    base, head = tree(parents[0]), tree(st["oid"])
    missing = set()
    for variant in (tree(stash_oid), tree(parents[1])):
        for path in base.keys() | variant.keys():
            if variant.get(path) != base.get(path) and head.get(path) != variant.get(path):
                missing.add(path)
    if len(parents) == 3:
        for path, entry in tree(parents[2]).items():
            if head.get(path) != entry:
                missing.add(path)
    if missing:
        reasons.append(f"{len(missing)} saved path version(s) are not proven present in HEAD; retain the stash.")
    current, rc, _ = repo._required("rev-parse", "--verify", "HEAD")
    selected, src, _ = repo._required("rev-parse", "--verify", "--end-of-options", target + "^{commit}")
    if rc or src or current.strip() != st["oid"] or selected.strip() != stash_oid:
        reasons.append("HEAD or the selected stash changed during proof; refresh.")
    reasons.extend(repo.read_errors)
    return {"safe": not reasons, "reasons": reasons,
            "stash_oid": stash_oid, "retained_in_head": st["oid"],
            "basis": "exact tree modes/object IDs for saved index, worktree, and untracked deltas"}


def closeout_state(state: dict) -> dict:
    st = state.get("status") or {}
    counts = {
        "dirty_file_count": len(state.get("files", [])),
        "conflict_count": len(st.get("conflicts", [])),
        "stash_count": len(state.get("stashes", [])),
        "side_branch_count": len(state.get("side_branches", [])),
        "extra_worktree_count": state.get("extra_worktree_count"),
        "unpushed_commit_count": state.get("unpushed_commit_count"),
    }
    remaining = [name for name, value in counts.items() if value != 0]
    if st.get("branch") != "main" or st.get("detached"):
        remaining.append("not_on_main")
    if state.get("main_equals_origin_main") is not True:
        remaining.append("main_not_verified_equal_to_origin_main")
    if state.get("index_inventory", {}).get("hidden_paths"):
        remaining.append("status_hidden_paths")
    if state.get("active_operations") or state.get("index_locked"):
        remaining.append("git_operation_in_progress")
    storage = state.get("object_storage") or {}
    storage_complete = (
        storage.get("complete") is True
        and isinstance(storage.get("errors"), list) and not storage["errors"]
        and type(storage.get("loose_count")) is int and storage["loose_count"] >= 0
        and type(storage.get("loose_bytes")) is int and storage["loose_bytes"] >= 0
        and type(storage.get("maintenance_required")) is bool
    )
    if storage_complete and storage["maintenance_required"]:
        remaining.append("object_storage_maintenance")
    retirement = state.get("branch_retirement")
    if isinstance(retirement, dict) and retirement.get("pending") != "absent":
        # An interrupted governed retirement keeps its receipt and marker until it is finished.
        remaining.append("branch_retirement_unfinished")
    complete = (state.get("read_complete") is True and state.get("is_repo") is True
                and state.get("topology", {}).get("kind") == "own_repo"
                and storage_complete)
    if not storage_complete:
        remaining.append("object_storage_incomplete")
    return {**counts, "status": ("BLOCKED" if not complete else
                                 "RECONCILE" if remaining else "LOCAL_STATE_COMPLETE"),
            "local_state_complete": complete and not remaining,
            "remaining": remaining, "remote_verified": False,
            "basis": "Local refs only; remote synchronization must be established by the requested delivery workflow."}


# ----------------------------------------------------------------------------
# state builder
# ----------------------------------------------------------------------------
def _incomplete_state(state: dict, repo: GitRepo, config: dict, started: float) -> dict:
    """Publish an explicit refusal without continuing repository inspection."""
    state["read_complete"] = False
    state["read_errors"] = list(dict.fromkeys(state.get("read_errors", []) + repo.read_errors))
    state["status"].update(ok=False, complete=False, oid=None, submodules=[],
                           ahead_behind_known=False, error="; ".join(state["read_errors"]))
    state.update(index_inventory={"fingerprint": None, "hidden_paths": [], "gitlinks": [],
                                  "unmerged_paths": []},
                 worktrees=[], extra_worktree_count=None, stale_worktree_count=None,
                 active_operations=[], index_locked=None, untracked_inventory=[],
                 ignored_count=None, unpushed_commit_count=None, branch_ahead_commit_count=None,
                 unpushed_count_scope="Uninspected local refs", main_equals_origin_main=None,
                 main_oid=None, origin_main_oid=None, refs_fingerprint=None,
                 consistency="Inspection stopped at admission; inventories are unknown.")
    state["scores"] = state.get("scores") or compute_scores(state)
    state["actions"] = {name: assess_action(state, name) for name in (
        "commit_index", "discard_tracked", "clean_untracked", "clean_ignored",
        "maintain_objects", *REF_ACTIONS)}
    if config.get("operation"):
        requested_action(state, config["operation"], config.get("target"), config.get("expected_binding"))
    state["closeout"] = closeout_state(state)
    state["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    return state


def build_state(repo: GitRepo, config: dict) -> dict:
    started = time.perf_counter()
    repo.read_errors = []
    try:
        with open(__file__, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != ENGINE_SOURCE_SHA256:
                repo.read_errors.append("GIT_REAL source changed after this process started; reconnect/restart it.")
    except OSError:
        repo.read_errors.append("Loaded GIT_REAL source cannot be verified")
    root = repo.root
    now = datetime.now(timezone.utc).astimezone()
    state = {
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "engine_source_sha256": ENGINE_SOURCE_SHA256,
        "publication_id": os.urandom(16).hex(),
        "request_id": config.get("request_id"),
        "path_defaulted": bool(config.get("path_defaulted")),
        "secret_scan_state": "SKIPPED_BY_OWNER_POLICY",
        "remote_verification": "LOCAL_TRACKING_REFS_ONLY",
        "generated_at": now.isoformat(timespec="seconds"),
        "generated_at_human": now.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "root": root,
        "root_name": os.path.basename(root.rstrip("/")) or root,
        "is_repo": None,
        "has_commits": False,
        "status": {"branch": None, "upstream": None, "ahead": 0, "behind": 0,
                   "detached": False, "staged": [], "modified": [], "untracked": [],
                   "conflicts": [], "renamed": []},
        "files": [],
        "branches": [], "default_branch": None, "side_branches": [],
        "ignored": [], "ignored_count": 0,
        "unpushed": [], "stashes": [], "remotes": [], "last_commit": None,
        "gitignore_suggestions": [],
        "scores": {},
        "topology": {"kind": "unknown", "toplevel": None},
        "stashes_detail": [],
        "stash_summary": {
            "count": 0, "empty": 0, "superseded": 0, "unmerged": 0,
            "unknown": 0, "inspected": 0, "uninspected": 0,
            "inspection_complete": True,
        },
        "read_complete": True,
        "read_errors": [],
        "object_storage": {"complete": False, "errors": ["Object storage not inspected"],
                           "loose_count": None, "loose_bytes": None,
                           "maintenance_required": None},
        "remotes_detail": [],
        "push_weight": {},
    }

    if repo.read_errors:
        return _incomplete_state(state, repo, config, started)
    state["is_repo"] = repo.is_repo()
    if not state["is_repo"]:
        state["read_complete"] = False
        state["read_errors"] = ["Not a readable Git working tree"]
        state["topology"] = {
            "kind": "untracked",
            "toplevel": None,
            "note": "Not inside any git repo - a plain directory. `git init` to make it its own repo.",
        }
        state["scores"] = {
            "safe_commit": 0, "safe_commit_band": "STOP",
            "safe_commit_label": "NOT A GIT REPO",
            "safe_commit_reasons": ["This folder is not a git repository. Run `git init` (or `gitreal . --init`)."],
            "safe_delete": 0, "safe_delete_band": "STOP",
            "safe_delete_label": "NOT A GIT REPO",
            "safe_delete_reasons": ["No git repository to track yet."],
        }
        return _incomplete_state(state, repo, config, started)

    # Hooks legitimately export the default index/repository paths. Accept those
    # exact paths, but do not silently inspect a different index or repository.
    gitdir = os.path.join(root, ".git")
    if os.path.isfile(gitdir):
        try:
            with open(gitdir, encoding="utf-8") as fh:
                link = fh.readline().rstrip("\n")
            if not link.startswith("gitdir: "):
                raise ValueError("not a gitfile")
            gitdir = os.path.abspath(os.path.join(root, link[8:]))
        except (OSError, ValueError):
            repo.read_errors.append("Linked worktree gitdir could not be resolved")
    expected = {"GIT_DIR": gitdir, "GIT_WORK_TREE": root,
                "GIT_INDEX_FILE": os.path.join(gitdir, "index")}
    allowed_environment = config.get("_allowed_git_environment") or {}
    git_environment = getattr(repo, "git_environment", None)
    git_environment = os.environ if git_environment is None else git_environment
    redirected = []
    for key, destination in expected.items():
        value = git_environment.get(key)
        if not value:
            continue
        allowed = allowed_environment.get(key)
        if allowed and _environment_matches(key, value, allowed):
            continue
        actual = value if os.path.isabs(value) else os.path.join(root, value)
        if os.path.normcase(os.path.realpath(actual)) != os.path.normcase(os.path.realpath(destination)):
            redirected.append(key)
    for key in ("GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_REPLACE_REF_BASE", "GIT_GRAFT_FILE",
                "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
        value = git_environment.get(key)
        if not value:
            continue
        allowed = allowed_environment.get(key)
        if allowed and _environment_matches(key, value, allowed):
            continue
        redirected.append(key)
    if redirected:
        repo.read_errors.append("Git environment redirects repository/index scope: " + ", ".join(redirected))
        return _incomplete_state(state, repo, config, started)

    try:
        _readonly_index_admission(repo)
    except (OSError, ValueError, RuntimeError) as exc:
        repo.read_errors.append(str(exc))
        return _incomplete_state(state, repo, config, started)

    # topology (#3): own repo vs tracked-inside-a-parent (half-extracted standalone)
    top = repo.toplevel()
    if top and os.path.normcase(os.path.realpath(top)) != os.path.normcase(os.path.realpath(root)):
        state["topology"] = {
            "kind": "tracked_inside_parent",
            "toplevel": top,
            "note": (f"'{state['root_name']}' is NOT its own git repo - it is tracked "
                     f"inside {top}. git commands run here operate on that PARENT repo, "
                     f"so every field below reflects the parent, not this folder. "
                     "Request the actual repository root before a Git action."),
        }
        parent = build_state(GitRepo(top), config)
        parent["requested_root"] = root
        parent["topology"] = state["topology"]
        parent["scores"] = compute_scores(parent)
        parent["actions"] = {name: assess_action(parent, name) for name in parent.get("actions", {})}
        if config.get("operation") in REF_ACTIONS:
            requested_action(parent, config["operation"], config.get("target"), config.get("expected_binding"))
        parent["closeout"] = closeout_state(parent)
        return parent
    else:
        state["topology"] = {"kind": "own_repo", "toplevel": top or root}
    if not top:
        repo.read_errors.append("Repository root could not be resolved")
    status_permitted = True
    if config.get("operation") in REF_ACTIONS:
        try:
            state["ref_inspection_preflight"] = _ref_inspection_preflight(repo)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            status_permitted = False
            repo.read_errors.append(str(exc))
    st = repo.status() if status_permitted else {
        **state["status"], "oid": None, "ok": False, "complete": False,
        "submodules": [], "ahead_behind_known": False,
        "error": "Read-only ref inspection preflight failed; status filters were not invoked.",
    }
    state["has_commits"] = bool(st.get("oid") and st["oid"] != "(initial)")
    state["status"] = st
    if st.get("ok") is False or st.get("complete") is False:
        state["read_complete"] = False
        state["read_errors"] = [st.get("error") or "git status failed"]
    state["remotes"] = repo.remotes()
    state["last_commit"] = repo.last_commit()
    state["stashes"] = repo.stashes()
    state["unpushed"] = repo.unpushed_commits(has_upstream=bool(st.get("upstream")))
    state["local_commits_without_upstream"] = state["has_commits"] and not st.get("upstream")
    state["unpushed_commit_count"] = st.get("ahead") if st.get("ahead_behind_known") else None
    if not state["has_commits"]:
        state["unpushed_commit_count"] = 0
    if st.get("upstream") and not st.get("ahead_behind_known"):
        repo.read_errors.append("Upstream comparison is missing or unavailable")
    state["index_inventory"] = repo.index_inventory()
    state["worktrees"] = repo.worktrees()
    state["extra_worktree_count"] = max(0, len(state["worktrees"]) - 1)
    state["stale_worktree_count"] = sum(bool(w.get("prunable")) for w in state["worktrees"])
    state.update(repo.operation_markers())
    refs = repo.refs_inventory()
    state["refs"] = refs
    state["refs_fingerprint"] = hashlib.sha256(
        json.dumps(refs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    state["object_storage"] = repo.object_storage()
    state["branch_retirement"] = repo.branch_retirement()
    if state["object_storage"]["complete"] is not True:
        repo.read_errors.extend(state["object_storage"]["errors"] or ["Object storage inventory incomplete"])
    if bool(refs.get("refs/stash")) != bool(state["stashes"]):
        repo.read_errors.append("Stash ref and reflog inventory disagree; hidden stash work must be preserved.")
    overlays = [name for name in refs if name.startswith("refs/replace/")]
    graft_path, graft_rc, _ = repo._required("rev-parse", "--git-path", "info/grafts")
    if not graft_rc and os.path.lexists(os.path.join(root, graft_path.rstrip("\n"))):
        overlays.append("info/grafts")
    state["history_overlays"] = overlays
    if overlays:
        repo.read_errors.append("Replacement refs or grafts make history-based recovery unproven; remove that ambiguity before acting.")
    state["upstream_is_remote_tracking_ref"] = bool(st.get("upstream") and "refs/remotes/" + st["upstream"] in refs)
    if state["has_commits"] and not state["upstream_is_remote_tracking_ref"]:
        state["local_commits_without_upstream"] = True
        state["unpushed_commit_count"] = None
    state["branch_ahead_commit_count"] = st.get("ahead") if st.get("ahead_behind_known") else None
    state["unpushed_count_scope"] = "All locally referenced commits (including tags/custom refs/worktrees), absent from all local remote-tracking refs"
    if any(name.startswith("refs/remotes/") for name in refs):
        count, count_rc, _ = repo._required("rev-list", "--count", "--all", "--not", "--remotes")
        if not count_rc and count.strip().isdigit():
            state["unpushed_commit_count"] = int(count.strip())
        else:
            state["unpushed_commit_count"] = None
            repo.read_errors.append("Local-ref commit coverage could not be counted")
    state["main_oid"] = refs.get("refs/heads/main")
    state["origin_main_oid"] = refs.get("refs/remotes/origin/main")
    state["main_equals_origin_main"] = (
        state["main_oid"] == state["origin_main_oid"]
        if state["main_oid"] and state["origin_main_oid"] else None)

    # stash triage (#2): dead/superseded vs unmerged work hiding in stashes
    sdet = [] if config.get("quick") else repo.stash_details()
    state["stashes_detail"] = sdet
    state["stash_summary"] = summarize_stashes(state["stashes"], sdet)
    if state["stash_summary"].get("inspection_complete") is False:
        err = state["stash_summary"].get("error")
        if err:
            state["read_errors"] = list(state.get("read_errors") or []) + [err]

    # Remote URL / basic SSH configuration hints; no authentication occurs here.
    rdetail = []
    for rn in state["remotes"]:
        ident = resolve_remote_identity(repo.remote_url(rn) or "")
        ident["name"] = rn
        rdetail.append(ident)
    state["remotes_detail"] = rdetail

    # push weight (#6): pack size + largest tracked blobs -> know a slow/heavy push first
    pack = None if config.get("quick") else repo.pack_size_bytes()
    blobs = [] if config.get("quick") else repo.largest_tracked_blobs(5)
    heavy_blobs = [b for b in blobs if b["size"] >= LARGE_FILE_WARN]
    state["push_weight"] = {
        "pack_bytes": pack,
        "pack_human": human_size(pack),
        "largest_blobs": [
            {"path": b["path"], "size": b["size"], "human": human_size(b["size"])}
            for b in blobs
        ],
        "assessed": not config.get("quick", False),
        "heavy": (bool(heavy_blobs) or pack >= 100_000_000) if pack is not None else None,
        "heavy_note": (
            f"{human_size(pack)} of objects; heavy tracked files: "
            + ", ".join(f"{b['path']} ({human_size(b['size'])})" for b in heavy_blobs[:3])
        ) if heavy_blobs else None,
    }

    # branches
    branches = repo.branches()
    state["branches"] = branches
    default = repo.default_branch()
    state["default_branch"] = default
    merged = repo.merged_branches(default) if default else set()
    side = []
    for b in branches:
        if default and b["name"] == default:
            continue
        b2 = dict(b)
        b2["merged_into_default"] = b["name"] in merged if default else None
        b2["pushed"] = bool(b["upstream"] and "refs/remotes/" + b["upstream"] in refs
                            and not re.search(r"ahead|gone", b["track"]))
        b2["pushed_basis"] = "local_tracking_ref_only"
        side.append(b2)
    state["side_branches"] = side

    # ignored
    ignored = repo.ignored_entries()
    state["untracked_inventory"] = repo.untracked_entries()
    state["ignored"] = ignored[:500]
    state["ignored_count"] = len(ignored)

    # Assemble the dirty/staged/untracked/conflict file list. Ordinary status
    # deliberately does not inspect file bytes for secrets.
    files = []
    seen = set()
    staged_sizes = repo.staged_blob_sizes(st["staged"])

    def add_file(path, category, **extra):
        if path in seen:
            # merge categories: prefer the "worst"
            for f in files:
                if f["path"] == path:
                    f.update({k: v for k, v in extra.items() if v})
                    return
        seen.add(path)
        full = os.path.join(root, path.rstrip("/"))
        working_size = None
        try:
            info = os.lstat(full)
            if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                working_size = info.st_size
        except FileNotFoundError:
            if category in ("new", "junk"):
                repo.read_errors.append("An untracked path disappeared during inventory")
        except OSError:
            repo.read_errors.append("A working path could not be inspected")
        staged_size = staged_sizes.get(extra.get("oid")) if category == "staged" else None
        # A staged Git LFS asset is a small pointer in the index and an expanded
        # payload in the working tree. Commit risk must measure what Git will
        # actually record, while retaining the working size for visibility.
        size = staged_size if staged_size is not None else working_size
        entry = {
            "path": path, "category": category, "size": size,
            "working_size": working_size, "staged_size": staged_size,
            "large": bool(size and size >= LARGE_FILE_WARN),
            "huge": bool(size and size >= LARGE_FILE_CRIT),
            "artifact_candidate": artifact_hint(path),
        }
        entry.update(extra)
        files.append(entry)

    for s in st["staged"]:
        add_file(s["path"], "staged", staged=True, x=s.get("x"), mode=s.get("mode"), oid=s.get("oid"))
    for m in st["modified"]:
        add_file(m["path"], "modified", modified=True, y=m.get("y"))
    for c in st["conflicts"]:
        add_file(c, "conflict", conflict=True)
    for u in st["untracked"]:
        cat = classify_untracked(root, u)
        add_file(u, cat, untracked=True)

    mark_established_paths(repo, files)
    state["files"] = files


    # gitignore suggestions: junk present and not already ignored
    suggestions = []
    present = set()
    for f in files:
        if (not f.get("untracked") or not f.get("artifact_candidate")
                or f.get("artifact_established") == "reviewed"):
            continue
        base = f["path"].rstrip("/").split("/")[-1]
        # find a suggestion key contained in the path
        for key, pat in GITIGNORE_SUGGESTIONS.items():
            if key == base or key in f["path"].split("/"):
                if pat not in present and pat not in _read_gitignore_lines(root):
                    suggestions.append({"pattern": pat, "reason": f"untracked {f['path']}"})
                    present.add(pat)
                break
    state["gitignore_suggestions"] = suggestions

    # Recheck the observed state so an intervening Git edit is not silently mixed
    # into a snapshot. This detects changes during inspection, not future writers.
    if status_permitted and repo.status() != st:
        repo.read_errors.append("Git status changed during inspection; refresh before acting")
    if repo.refs_inventory() != refs:
        repo.read_errors.append("Git refs changed during inspection; refresh before acting")
    if repo.object_storage() != state["object_storage"]:
        repo.read_errors.append("Git object storage or maintenance configuration changed during inspection; refresh before acting")
    if repo.index_inventory()["fingerprint"] != state["index_inventory"]["fingerprint"]:
        repo.read_errors.append("Git index changed during inspection; refresh before acting")
    if repo.ignored_entries() != ignored:
        repo.read_errors.append("Ignored paths changed during inspection; refresh before acting")
    if repo.untracked_entries() != state["untracked_inventory"]:
        repo.read_errors.append("Untracked paths changed during inspection; refresh before acting")
    if repo.stashes() != state["stashes"]:
        repo.read_errors.append("Stash inventory changed during inspection; refresh before acting")
    if repo.worktrees() != state["worktrees"]:
        repo.read_errors.append("Worktree inventory changed during inspection; refresh before acting")
    markers = repo.operation_markers()
    if any(state[key] != value for key, value in markers.items()):
        repo.read_errors.append("Git operation state changed during inspection; refresh before acting")
    if status_permitted and repo.status() != st:
        repo.read_errors.append("Working-tree state changed at the final observation; refresh before acting")
    state["consistency"] = "Repeated metadata observations, not an atomic filesystem snapshot or a lock on future writers."
    state["read_errors"] = list(dict.fromkeys(state["read_errors"] + repo.read_errors))
    state["read_complete"] = bool(state["read_complete"] and not state["read_errors"])
    state["scores"] = compute_scores(state)
    state["actions"] = {name: assess_action(state, name) for name in (
        "commit_index", "discard_tracked", "clean_untracked", "clean_ignored",
        "maintain_objects", *REF_ACTIONS)}
    if config.get("operation") in REF_ACTIONS:
        try:
            state["ref_operation_inputs"], _ = _ref_operation_inputs(repo, state)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            state["ref_operation_errors"] = [str(exc)]
        requested_action(state, config["operation"], config.get("target"), config.get("expected_binding"))
    state["closeout"] = closeout_state(state)
    state["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    return state


def _read_gitignore_lines(root: str) -> set[str]:
    p = os.path.join(root, ".gitignore")
    if not os.path.isfile(p):
        return set()
    try:
        with open(p, "r", errors="replace") as fh:
            return {l.strip() for l in fh if l.strip() and not l.strip().startswith("#")}
    except Exception:  # noqa: BLE001
        return set()


def add_to_gitignore(root: str, pattern: str) -> bool:
    """Append to one ordinary, unshared file belonging to the selected root."""
    if not isinstance(pattern, str) or any(c in pattern for c in ("\n", "\r", "\0")):
        return False
    pattern = pattern.strip()
    if not pattern:
        return False
    path = os.path.join(root, ".gitignore")
    try:
        # Check before opening special files. Recheck the open handle against
        # the directory entry before writing, even on hosts without O_NOFOLLOW.
        try:
            previous = os.lstat(path)
        except FileNotFoundError:
            previous = None
        flags = (os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        if previous is None:
            flags |= os.O_CREAT | os.O_EXCL
        elif not stat.S_ISREG(previous.st_mode) or previous.st_nlink != 1:
            return False
        encoded = pattern.encode("utf-8")
        with os.fdopen(os.open(path, flags, 0o666), "r+b") as file:
            opened = os.fstat(file.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                    or (previous is not None and not os.path.samestat(previous, opened))):
                return False
            data = file.read()
            if any(line.strip() == encoded for line in data.splitlines()):
                return True
            current = os.lstat(path)
            if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                    or not os.path.samestat(current, opened)):
                return False
            newline = os.linesep.encode("ascii")
            prefix = newline if data and not data.endswith(b"\n") else b""
            file.seek(0, os.SEEK_END)
            file.write(prefix + encoded + newline)
        return True
    except (OSError, ValueError):
        return False


# ----------------------------------------------------------------------------
# HTML dashboard (self-contained; live-polls /api/state, falls back to embedded)
# ----------------------------------------------------------------------------
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GIT_REAL - __ROOT_NAME__</title>
<style>
:root{
  /* Dashboard — remapped by MEANING, not hue. Clean/safe burns signal-lime (verified),
     needs-attention glows violet (inferred), unsafe is coral (live risk), inert is slate. */
  --void:#06070d; --cyan:#c9f24d; --green:#c9f24d; --electric:#c9f24d; --git:#8b6cff;
  --ice:#c9f24d; --amber:#8b6cff; --bad:#ff5f56; --bad-deep:#ff5f56; --grey:#5d6480;
  --ink:#eef0f6; --muted:#8b90a6;
  --glass:#0f1220; --line:#1e2338; --gline:#2b3352;
  --good:#c9f24d; --warn:#8b6cff;
  --lift:none;
  --blue:#c9f24d; --blue-bright:#c9f24d; --panel:#0f1220; --panel2:#141829;
  --signal:#c9f24d; --infer:#8b6cff; --unknown:#5d6480; --alert:#ff5f56; --faint:#565d75;
  --mono:ui-monospace,'SF Mono','JetBrains Mono',Menlo,Consolas,monospace;
  --sans:'Archivo','Inter',system-ui,-apple-system,sans-serif;
}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--void);color:var(--ink);font-family:var(--mono);font-size:14px;
  line-height:1.5;padding:22px;min-height:100vh;position:relative;letter-spacing:.01em}
/* OVERDRIVE background layers (fixed, behind scrolling content) */
#core{position:fixed;inset:0;z-index:0;pointer-events:none}
.aurora{position:fixed;inset:-25%;z-index:0;filter:blur(86px);opacity:.34;pointer-events:none}
.aurora b{position:absolute;border-radius:50%;mix-blend-mode:screen;display:block}
.aurora .b1{width:48vw;height:48vw;background:radial-gradient(circle,#0156EE 0,transparent 66%);top:-14%;left:-8%;animation:f1 23s ease-in-out infinite}
.aurora .b2{width:42vw;height:42vw;background:radial-gradient(circle,#09E1E5 0,transparent 66%);bottom:4%;right:-8%;animation:f2 27s ease-in-out infinite}
.aurora .b3{width:40vw;height:40vw;background:radial-gradient(circle,#02EAA3 0,transparent 66%);bottom:-18%;left:20%;animation:f1 25s ease-in-out infinite}
@keyframes f1{50%{transform:translate(6vw,5vh) scale(1.12)}}
@keyframes f2{50%{transform:translate(-6vw,7vh) scale(1.1)}}
.bgrid{position:fixed;inset:0;z-index:0;pointer-events:none;
  background:linear-gradient(rgba(10,150,250,.12) 1px,transparent 1px) 0 0/100% 42px,linear-gradient(90deg,rgba(10,150,250,.12) 1px,transparent 1px) 0 0/42px 100%;
  mask:radial-gradient(circle at 50% 22%,#000 46%,transparent 100%);animation:drift 24s linear infinite}
@keyframes drift{to{background-position:0 42px,42px 0}}
.bscan{position:fixed;inset:0;z-index:0;pointer-events:none;background:repeating-linear-gradient(0deg,rgba(9,225,229,.03) 0 2px,transparent 2px 4px);mix-blend-mode:screen}
.frame{position:fixed;inset:10px;z-index:5;pointer-events:none}
.frame i{position:absolute;width:24px;height:24px;border:2px solid var(--cyan);opacity:.5;filter:drop-shadow(0 0 6px var(--cyan))}
.frame i:nth-child(1){top:0;left:0;border-right:0;border-bottom:0}.frame i:nth-child(2){top:0;right:0;border-left:0;border-bottom:0}
.frame i:nth-child(3){bottom:0;left:0;border-right:0;border-top:0}.frame i:nth-child(4){bottom:0;right:0;border-left:0;border-top:0}
a{color:var(--cyan);text-decoration:none}
h1,h2,h3{font-family:var(--mono);font-weight:700;letter-spacing:.04em;margin:0}
.clip{clip-path:none}
.wrap{max-width:1200px;margin:0 auto;position:relative;z-index:2}
header{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:6px}
.logo{font-family:var(--mono);font-size:23px;font-weight:800;letter-spacing:.12em;color:#fff;text-shadow:0 0 22px rgba(9,225,229,.7)}
.logo b{color:var(--green);text-shadow:0 0 20px rgba(2,234,163,.9)}
.tag{color:var(--muted);font-size:12px;font-family:var(--mono)}
.path{font-family:var(--mono);font-size:12px;color:var(--muted);word-break:break-all;margin:2px 0 16px}
.slogan{font-family:var(--mono);font-size:12px;color:var(--ice);opacity:.85;margin-left:auto}
.grid{display:grid;gap:15px}
.panel{background:var(--glass);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
  border:1px solid var(--gline);border-radius:16px;padding:16px 18px;
  box-shadow:var(--lift),inset 0 1px 0 rgba(255,255,255,.1)}
.panel h2{font-size:12px;letter-spacing:.18em;color:var(--ice);text-transform:uppercase;margin-bottom:12px;
  display:flex;align-items:center;gap:8px}
.scores{grid-template-columns:1fr 1fr}
.gauge{display:flex;align-items:center;gap:18px}
.dial{--p:0;--c:var(--green);width:112px;height:112px;border-radius:50%;flex:0 0 auto;
  background:conic-gradient(var(--c) calc(var(--p)*1%),rgba(255,255,255,.05) 0);display:grid;place-items:center;
  filter:drop-shadow(0 0 16px var(--c))}
.dial::after{content:'';width:86px;height:86px;border-radius:50%;background:radial-gradient(circle at 50% 35%,#04122b,#01060f);border:1px solid rgba(255,255,255,.06)}
.dial .num{position:absolute;font-family:var(--mono);font-size:30px;font-weight:800;color:#fff;text-shadow:0 0 16px var(--c)}
.dialwrap{position:relative;display:grid;place-items:center}
/* COMMIT reactor */
.reactorbox{position:relative;width:150px;height:150px;flex:0 0 auto;display:grid;place-items:center}
.reactorbox canvas{position:absolute;inset:0;width:100%;height:100%}
.reactorbox .rnum{position:relative;z-index:2;font-family:var(--mono);font-size:44px;font-weight:800;color:#fff;text-shadow:0 0 26px var(--rc,#FF3B5C),0 3px 12px rgba(0,0,0,.85)}
.reactorbox::before{content:'';position:absolute;width:118px;height:118px;border-radius:50%;background:radial-gradient(circle,rgba(2,3,14,.6) 30%,transparent 72%)}
.scoremeta{min-width:0}
.scoremeta .label{font-family:var(--mono);font-size:16px;font-weight:800;letter-spacing:.03em;margin-bottom:4px}
.scoremeta .sub{color:var(--muted);font-size:12px;margin-bottom:8px}
.reasons{list-style:none;padding:0;margin:0;font-size:12px;color:var(--ink)}
.reasons li{padding:3px 0 3px 14px;position:relative;color:#c4d2e6}
.reasons li::before{content:'›';position:absolute;left:0;color:var(--cyan)}
.go{color:var(--good)} .caution{color:var(--warn)} .stop{color:var(--bad)}
.alert{border:1px solid rgba(255,59,92,.55);border-radius:14px;background:linear-gradient(90deg,rgba(255,59,92,.2),rgba(255,59,92,.04));
  display:flex;align-items:center;gap:14px;padding:14px 18px;margin-bottom:15px;box-shadow:var(--lift),0 0 28px rgba(255,59,92,.32)}
.tri{font-size:28px;color:var(--bad-deep);animation:blink 1s steps(2,start) infinite;line-height:1}
@keyframes blink{50%{opacity:.2}}
.alert .txt b{color:#fff;font-family:var(--mono);letter-spacing:.03em}
.alert .txt{font-size:13px}
.cols{grid-template-columns:1fr 1fr}
.cols3{grid-template-columns:1fr 1fr 1fr}
.stat{display:flex;justify-content:space-between;align-items:baseline;padding:5px 0;border-bottom:1px solid rgba(255,255,255,.06)}
.stat:last-child{border-bottom:none}
.stat .k{color:var(--muted);font-size:12px;font-family:var(--mono)}
.stat .v{font-family:var(--mono);font-size:14px}
.flist{list-style:none;padding:0;margin:0;max-height:260px;overflow:auto}
.flist li{display:flex;align-items:center;gap:8px;padding:6px;border-bottom:1px solid rgba(255,255,255,.05);font-size:12.5px}
.flist li:hover{background:rgba(40,70,120,.3)}
.badge{font-family:var(--mono);font-size:10px;font-weight:700;padding:2px 7px;border-radius:5px;letter-spacing:.05em;flex:0 0 auto}
.b-dirty{background:rgba(10,150,250,.16);color:var(--electric);border:1px solid rgba(10,150,250,.5)}
.b-staged{background:rgba(2,234,163,.14);color:var(--green);border:1px solid rgba(2,234,163,.5)}
.b-new{background:rgba(9,225,229,.14);color:var(--cyan);border:1px solid rgba(9,225,229,.5);box-shadow:0 0 10px rgba(9,225,229,.3)}
.b-junk{background:rgba(120,136,168,.14);color:var(--grey);border:1px solid rgba(120,136,168,.4)}
.b-conflict{background:rgba(255,59,92,.16);color:var(--bad);border:1px solid rgba(255,59,92,.5)}
.b-secret{background:var(--bad);color:#fff;box-shadow:0 0 12px rgba(255,59,92,.6);animation:blink 1.1s steps(2,start) infinite}
.b-large{background:rgba(184,139,224,.16);color:#b88be0;border:1px solid rgba(184,139,224,.4)}
.fpath{font-family:var(--mono);word-break:break-all;flex:1 1 auto}
.fsize{color:var(--muted);font-size:11px;flex:0 0 auto}
.empty{color:var(--muted);font-size:12px;font-style:italic;padding:6px 0}
.addrow{display:flex;gap:8px;margin-top:10px}
.addrow input{flex:1;background:rgba(2,9,22,.6);border:1px solid var(--line);color:var(--ink);
  font-family:var(--mono);font-size:12px;padding:8px 10px;outline:none;border-radius:8px}
.addrow input:focus{border-color:var(--cyan)}
button{font-family:var(--mono);font-size:12px;letter-spacing:.04em;cursor:pointer;border-radius:8px;
  background:var(--git);color:#fff;border:none;padding:8px 14px;font-weight:700;box-shadow:0 0 16px rgba(1,86,238,.4)}
button:hover{background:var(--electric)}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--ink);box-shadow:none}
button.ghost:hover{border-color:var(--cyan);color:#fff}
button.warn{background:var(--warn);color:#1a1206;box-shadow:0 0 16px rgba(255,176,32,.4)}
.sugg{display:flex;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid rgba(255,255,255,.06)}
.sugg code{font-family:var(--mono);background:rgba(2,9,22,.6);padding:2px 7px;border:1px solid var(--line);font-size:12px;border-radius:5px}
.sugg .why{color:var(--muted);font-size:11px;flex:1}
.branchrow{display:flex;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.05);font-size:12.5px}
.dot{width:8px;height:8px;border-radius:50%;flex:0 0 auto}
.dot.merged{background:var(--good);box-shadow:0 0 8px var(--good)} .dot.unmerged{background:var(--warn);box-shadow:0 0 8px var(--warn)} .dot.main{background:var(--cyan);box-shadow:0 0 8px var(--cyan)}
.bname{font-family:var(--mono);color:#fff}
.bmeta{color:var(--ice);font-size:11px;margin-left:auto;text-align:right;font-style:italic}
.foot{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;
  font-family:var(--mono);margin-top:18px;flex-wrap:wrap;gap:8px}
.live{display:inline-flex;align-items:center;gap:6px}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--cyan);box-shadow:0 0 10px var(--cyan);animation:pulse 1.6s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:.35}50%{opacity:1}}
.toast{position:fixed;bottom:18px;right:18px;z-index:6;background:var(--panel2);backdrop-filter:blur(14px);border:1px solid var(--cyan);
  color:#fff;font-family:var(--mono);font-size:12px;padding:10px 14px;opacity:0;transform:translateY(8px);
  transition:.25s;border-radius:10px;box-shadow:var(--lift)}
.toast.show{opacity:1;transform:none}
.settings{display:none;margin-top:10px}
.settings.open{display:block}
.pill{font-family:var(--mono);font-size:10px;padding:2px 8px;border:1px solid var(--line);color:var(--ice);border-radius:20px}
@media(max-width:820px){.scores,.cols,.cols3{grid-template-columns:1fr}}

/* ===== Dashboard skin — appended override. Instrument behaviour untouched.
   The aurora blobs and glass blur were the old identity; the current layout uses a flat background
   with hard edges and mono data. ===== */
.aurora,.bgrid,.bscan{display:none!important}
body{background:var(--void)!important;font-family:var(--mono)!important}
.panel{background:var(--panel)!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important;
  border:1px solid var(--line)!important;border-radius:0!important;box-shadow:none!important}
h1,h2,h3{font-family:var(--sans)!important;font-weight:800!important;letter-spacing:-.03em!important}
button,.btn,.pill,.chip,input,select{border-radius:0!important}
</style>
</head>
<body>
<canvas id="core"></canvas>
<div class="aurora"><b class="b1"></b><b class="b2"></b><b class="b3"></b></div>
<div class="bgrid"></div><div class="bscan"></div>
<div class="frame"><i></i><i></i><i></i><i></i></div>
<div class="wrap">
  <header>
    <span class="logo">GIT<b>_</b>REAL</span>
    <span class="tag">v__VERSION__ · situational awareness</span>
    <span class="slogan">Get real about your repo - never debug another agent's dirty tree.</span>
  </header>
  <div class="path" id="rootpath"></div>

  <div id="alertbox"></div>

  <div class="grid scores" style="margin-bottom:14px">
    <div class="panel clip" id="commitcard"></div>
    <div class="panel clip" id="deletecard"></div>
  </div>

  <div class="grid cols3" style="margin-bottom:14px">
    <div class="panel clip"><h2>Branch &amp; Push</h2><div id="branchstat"></div></div>
    <div class="panel clip"><h2>Repository</h2><div id="repostat"></div></div>
    <div class="panel clip"><h2>Stashes &amp; Remotes</h2><div id="miscstat"></div></div>
  </div>

  <div class="grid cols" style="margin-bottom:14px">
    <div class="panel clip">
      <h2>Working Tree <span class="pill" id="dirtycount"></span></h2>
      <ul class="flist" id="dirtylist"></ul>
    </div>
    <div class="panel clip">
      <h2>Branches <span class="pill" id="branchcount"></span></h2>
      <div id="branchlist"></div>
    </div>
  </div>

  <div class="grid cols" style="margin-bottom:14px">
    <div class="panel clip">
      <h2>.gitignore Suggestions</h2>
      <div id="suggestions"></div>
    </div>
    <div class="panel clip">
      <h2>Ignored <span class="pill" id="ignoredcount"></span></h2>
      <ul class="flist" id="ignoredlist"></ul>
    </div>
  </div>

  <div class="panel clip" style="margin-bottom:14px">
    <h2>Settings <button class="ghost" style="margin-left:auto;padding:4px 10px" onclick="toggleSettings()">toggle</button></h2>
    <div class="settings" id="settings">
      <div class="stat"><span class="k">Output JSON (for agents)</span><span class="v"><code>.git-real/git-real.json</code></span></div>
      <div class="stat"><span class="k">Refresh interval</span><span class="v" id="setinterval"></span></div>
      <p class="empty">Read-only dashboard. Agents read <code>.git-real/git-real.json</code> or query <code>GET /api/state</code>. To change the repo (gitignore, mute, init) use the CLI or the GIT_REAL MCP &mdash; the dashboard never writes.</p>
    </div>
  </div>

  <div class="foot">
    <span class="live"><span class="pulse"></span> live · updated <span id="updated"></span></span>
    <span id="reposcope"></span>
  </div>
</div>
<div class="toast" id="toast"></div>

<script>
const EMBEDDED = __STATE_JSON__;
const PORT = __PORT__;
let STATE = EMBEDDED;

function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function bandClass(b){return b==='GO'?'go':(b==='CAUTION'?'caution':'stop');}
function bytes(n){if(n==null)return '';const u=['B','KB','MB','GB'];let i=0,x=n;while(x>=1024&&i<3){x/=1024;i++;}return x.toFixed(x<10&&i>0?1:0)+u[i];}
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2200);}

function dial(score,band){
  const c=band==='GO'?'var(--good)':band==='CAUTION'?'var(--warn)':'var(--bad)';
  return `<div class="dialwrap"><div class="dial" style="--p:${score};--c:${c}"></div><span class="num">${score}</span></div>`;
}
function scoreCard(title,score,band,label,reasons,sub){
  return `<h2>${title}</h2><div class="gauge">${dial(score,band)}
    <div class="scoremeta"><div class="label ${bandClass(band)}">${esc(label)}</div>
    <div class="sub">${esc(sub||'')}</div>
    <ul class="reasons">${(reasons||[]).map(r=>`<li>${esc(r)}</li>`).join('')||'<li>-</li>'}</ul></div></div>`;
}

let RX={canvas:null,ctx:null,col:'255,90,110',parts:[]};
function reactorCard(title,score,band,label,reasons,sub){
  const col=band==='GO'?'2,234,163':band==='CAUTION'?'255,176,32':'255,90,110';
  return `<h2>${esc(title)}</h2><div class="gauge">
    <div class="reactorbox" style="--rc:rgb(${col})"><canvas></canvas><span class="rnum">${score==null?'-':score}</span></div>
    <div class="scoremeta"><div class="label ${bandClass(band)}">${esc(label)}</div>
    <div class="sub">${esc(sub||'')}</div>
    <ul class="reasons">${(reasons||[]).map(r=>`<li>${esc(r)}</li>`).join('')||'<li>-</li>'}</ul></div></div>`;
}
function mountReactor(band){
  RX.col=band==='GO'?'2,234,163':band==='CAUTION'?'255,176,32':'255,90,110';
  const c=document.querySelector('#commitcard .reactorbox canvas');
  if(!c){RX.canvas=null;return;} RX.canvas=c;RX.ctx=c.getContext('2d');
  if(!RX.parts.length)for(let i=0;i<70;i++)RX.parts.push({a:Math.random()*7,r:24+Math.random()*54,sp:(Math.random()*.006+.002)*(Math.random()<.5?1:-1),sz:Math.random()*1.5+.4,mix:Math.random()});
}
function reactorLoop(now){
  const c=RX.canvas,g=RX.ctx;
  if(c&&g){const b=c.getBoundingClientRect();if(b.width&&c.width!==Math.round(b.width)){c.width=Math.round(b.width);c.height=Math.round(b.height);}
    const W=c.width,H=c.height,cx=W/2,cy=H/2,t=now*.001,p=1+Math.sin(t*2)*.08,R=Math.min(W,H)*.16*p;
    g.clearRect(0,0,W,H);
    let gr=g.createRadialGradient(cx,cy,0,cx,cy,R*2.6);
    gr.addColorStop(0,'rgba('+RX.col+',.95)');gr.addColorStop(.34,'rgba('+RX.col+',.45)');gr.addColorStop(.72,'rgba('+RX.col+',.08)');gr.addColorStop(1,'rgba(0,0,0,0)');
    g.fillStyle=gr;g.beginPath();g.arc(cx,cy,R*2.6,0,7);g.fill();
    g.fillStyle='rgba(255,255,255,.45)';g.beginPath();g.arc(cx,cy,R*.32*p,0,7);g.fill();
    for(let k=0;k<3;k++){const rr=R*1.5+k*R*.55,sp=(k%2?-1:1)*(.3+k*.15);g.lineWidth=1.5;g.strokeStyle='rgba(9,225,229,'+(.5-k*.12)+')';g.shadowBlur=9;g.shadowColor='rgba(9,225,229,.7)';for(let s=0;s<5;s++){const a0=t*sp+s*1.45;g.beginPath();g.arc(cx,cy,rr,a0,a0+.9);g.stroke();}}g.shadowBlur=0;
    for(const q of RX.parts){q.a+=q.sp;const px=cx+Math.cos(q.a)*q.r,py=cy+Math.sin(q.a)*q.r*.9;const cc=q.mix<.4?'9,225,229':RX.col;g.fillStyle='rgba('+cc+',.9)';g.shadowBlur=6;g.shadowColor='rgba('+cc+',.8)';g.beginPath();g.arc(px,py,q.sz,0,7);g.fill();}g.shadowBlur=0;
  }
  requestAnimationFrame(reactorLoop);
}

function render(){
  const s=STATE, sc=s.scores||{};
  document.getElementById('rootpath').textContent=s.root||'';
  document.getElementById('commitcard').innerHTML=reactorCard('Commit review',sc.safe_commit,sc.safe_commit_band,sc.safe_commit_label,sc.safe_commit_reasons,'require actions.commit_index for the inspected index');
  mountReactor(sc.safe_commit_band);
  document.getElementById('deletecard').innerHTML=scoreCard('Preservation summary',sc.safe_delete,sc.safe_delete_band,sc.safe_delete_label,sc.safe_delete_reasons,'never authorizes deletion; request the exact operation');

  // alert (secret-byte enforcement is intentionally outside ordinary status)
  let ab=document.getElementById('alertbox'); ab.innerHTML='';
  // topology (#3): loud amber banner when this path is NOT its own repo
  const topo=s.topology||{};
  if(topo.kind==='tracked_inside_parent'){
    ab.innerHTML+=`<div class="alert clip" style="border-color:rgba(255,176,32,.55);background:linear-gradient(90deg,rgba(255,176,32,.16),rgba(255,176,32,.03))">`
      +`<span class="tri" style="color:#ffb020">&#9650;</span><div class="txt">`
      +`<b style="color:#ffb020">TOPOLOGY &mdash; not its own repo</b><br>${esc(topo.note||'This path is tracked inside a parent repo; every field reflects the parent, not this folder.')}</div></div>`;
  } else if(topo.kind==='untracked'){
    ab.innerHTML+=`<div class="alert clip" style="border-color:rgba(255,176,32,.4);background:linear-gradient(90deg,rgba(255,176,32,.1),rgba(255,176,32,.02))">`
      +`<span class="tri" style="color:#ffb020">&#9650;</span><div class="txt"><b style="color:#ffb020">Not a git repo</b><br>${esc(topo.note||'')}</div></div>`;
  }

  // branch & push
  const st=s.status||{};
  const branch=st.detached?'(detached HEAD)':(st.branch||'-');
  let bp='';
  bp+=stat('Current branch',esc(branch));
  bp+=stat('Upstream',st.upstream?esc(st.upstream):'<span class="caution">none set</span>');
  bp+=stat('Ahead / Behind',`<span class="${st.ahead?'caution':''}">${st.ahead||0}</span> / <span class="${st.behind?'caution':''}">${st.behind||0}</span>`);
  bp+=stat('Unpushed commits',`<span class="${(s.unpushed||[]).length?'caution':'go'}">${(s.unpushed||[]).length}</span>`);
  document.getElementById('branchstat').innerHTML=bp;

  // repo stat
  const dirty=(st.modified||[]).length, staged=(st.staged||[]).length, unt=(st.untracked||[]).length, conf=(st.conflicts||[]).length;
  let rs='';
  rs+=stat('Staged',`<span class="go">${staged}</span>`);
  rs+=stat('Modified (dirty)',`<span class="${dirty?'caution':''}">${dirty}</span>`);
  rs+=stat('Untracked',`<span class="${unt?'caution':''}">${unt}</span>`);
  rs+=stat('Conflicts',`<span class="${conf?'stop':'go'}">${conf}</span>`);
  rs+=stat('Last commit',s.last_commit?`${esc(s.last_commit.hash)} · ${esc(s.last_commit.when)}`:'-');
  document.getElementById('repostat').innerHTML=rs;

  // stashes (triaged) + remotes (identity) + push weight
  let ms='';
  const ss=s.stash_summary||{}, scount=ss.count||0;
  const sp=[];
  if(ss.unmerged)sp.push(`<span class="caution">${ss.unmerged} unmerged</span>`);
  if(ss.superseded)sp.push(`${ss.superseded} superseded`);
  if(ss.empty)sp.push(`<span style="color:var(--muted)">${ss.empty} empty</span>`);
  ms+=stat('Stashes',scount?`${scount} <span style="opacity:.75;font-size:11px">(${sp.join(', ')})</span>`:'<span class="go">0</span>');
  (s.stashes_detail||[]).slice(0,6).forEach(d=>{
    const vc=d.verdict==='unmerged'?'caution':(d.verdict==='superseded'?'go':'');
    const vl=d.verdict==='unmerged'?'PRESERVE':(d.verdict==='superseded'?'in HEAD':(d.verdict==='empty'?'empty':esc(d.verdict)));
    ms+=`<div class="stat"><span class="k" style="font-size:11px">${esc(d.ref)} <span style="opacity:.55">${esc((d.message||'').slice(0,22))}</span></span>`
      +`<span class="v ${vc}" style="font-size:11px">${vl} · +${d.added||0}/-${d.deleted||0}</span></div>`;
  });
  // remotes with resolved identity (which account/key a push authenticates as)
  const rd=s.remotes_detail||[];
  if(rd.length){
    rd.forEach(r=>{
      const idtxt=r.identity_file?esc(r.identity_file):(r.scheme==='https'?'https / token':'default ssh key');
      const alias=r.is_ssh_alias?` <span class="pill">alias→${esc(r.real_host||'')}</span>`:'';
      const warn=r.warning?`<span class="badge b-large" title="${esc(r.warning)}">⚠</span>`:'';
      ms+=`<div class="stat"><span class="k">${esc(r.name)} ${warn}</span>`
        +`<span class="v" style="font-size:11px">${idtxt}${alias}</span></div>`;
    });
  } else {
    ms+=stat('Remotes','<span class="caution">none</span>');
  }
  ms+=stat('Default branch',esc(s.default_branch||'-'));
  ms+=stat('Side branches',`<span class="${(s.side_branches||[]).length?'caution':''}">${(s.side_branches||[]).length}</span>`);
  const pw=s.push_weight||{};
  if(pw.pack_human)ms+=stat('Repo size (push weight)',`<span class="${pw.heavy?'caution':''}">${esc(pw.pack_human)}${pw.heavy?' ⚠ heavy':''}</span>`);
  document.getElementById('miscstat').innerHTML=ms;

  // dirty/working tree list
  const files=s.files||[];
  document.getElementById('dirtycount').textContent=files.length;
  const dl=document.getElementById('dirtylist');
  if(!files.length){dl.innerHTML='<div class="empty">Clean working tree - nothing dirty.</div>';}
  else dl.innerHTML=files.map(f=>{
    let badges='';
    const cat={staged:'b-staged',modified:'b-dirty',new:'b-new',junk:'b-junk',conflict:'b-conflict'}[f.category]||'b-dirty';
    const cname={staged:'STAGED',modified:'DIRTY',new:'NEW',junk:'JUNK',conflict:'CONFLICT'}[f.category]||'DIRTY';
    badges=`<span class="badge ${cat}">${cname}</span>`+badges;
    if(f.large)badges+='<span class="badge b-large">LARGE</span>';
    return `<li>${badges}<span class="fpath">${esc(f.path)}</span><span class="fsize">${bytes(f.size)}</span></li>`;
  }).join('');

  // branches
  const sb=s.side_branches||[];
  document.getElementById('branchcount').textContent=(s.branches||[]).length;
  const bl=document.getElementById('branchlist');
  let rows='';
  if(s.default_branch){
    const def=(s.branches||[]).find(b=>b.name===s.default_branch);
    rows+=`<div class="branchrow"><span class="dot main"></span><span class="bname">${esc(s.default_branch)}</span>
      <span class="pill">default</span><span class="bmeta">${esc(def?def.last_commit_rel:'')}</span></div>`;
  }
  sb.forEach(b=>{
    const merged=b.merged_into_default;
    const dot=merged?'merged':'unmerged';
    const tag=merged?'<span class="pill">merged</span>':'<span class="pill" style="color:var(--warn);border-color:var(--warn)">UNMERGED</span>';
    const push=b.pushed?'':'<span class="pill" style="color:var(--warn)">unpushed</span>';
    rows+=`<div class="branchrow"><span class="dot ${dot}"></span><span class="bname">${esc(b.name)}</span>${tag}${push}
      <span class="bmeta">${esc(b.last_commit_rel)}<br>${esc((b.subject||'').slice(0,40))}</span></div>`;
  });
  bl.innerHTML=rows||'<div class="empty">No branches.</div>';

  // suggestions
  const sg=s.gitignore_suggestions||[];
  const sd=document.getElementById('suggestions');
  if(!sg.length)sd.innerHTML='<div class="empty">No junk detected outside .gitignore. Clean.</div>';
  else sd.innerHTML=sg.map(x=>`<div class="sugg"><code>${esc(x.pattern)}</code>
    <span class="why">${esc(x.reason)}</span>
    <span class="why" style="opacity:.6">add to .gitignore</span></div>`).join('');

  // ignored
  const ig=s.ignored||[];
  document.getElementById('ignoredcount').textContent=s.ignored_count||0;
  const il=document.getElementById('ignoredlist');
  il.innerHTML=ig.length?ig.map(p=>`<li><span class="badge b-junk">IGNORED</span><span class="fpath">${esc(p)}</span></li>`).join(''):'<div class="empty">Nothing ignored.</div>';

  document.getElementById('updated').textContent=s.generated_at_human||'';
  document.getElementById('reposcope').textContent=`${esc(s.root_name||'')} · ${(s.files||[]).length} dirty · ${(s.side_branches||[]).length} side-branches`;
  document.getElementById('setinterval').textContent=(__INTERVAL__)+'s';
  document.title=`GIT_REAL - ${s.root_name||''} (${(s.scores||{}).safe_commit||0}/${(s.scores||{}).safe_delete||0})`;
}

function stat(k,v){return `<div class="stat"><span class="k">${esc(k)}</span><span class="v">${v}</span></div>`;}

async function refresh(){
  try{
    const r=await fetch(`http://127.0.0.1:${PORT}/api/state`,{cache:'no-store'});
    if(r.ok){STATE=await r.json();render();}
  }catch(e){/* offline static file - keep embedded snapshot */}
}
function toggleSettings(){document.getElementById('settings').classList.toggle('open');}

render();
(function(){const cv=document.getElementById('core');if(!cv)return;const g=cv.getContext('2d');let W,H;
function rs(){W=cv.width=innerWidth;H=cv.height=innerHeight;}rs();addEventListener('resize',rs);
const sf=[];for(let i=0;i<70;i++)sf.push({x:Math.random(),y:Math.random(),v:.0002+Math.random()*.0006,r:Math.random()*1.4+.3,c:Math.random()<.5?'9,225,229':'2,234,163',a:Math.random()*.4+.1});
(function bg(){g.clearRect(0,0,W,H);for(const s of sf){s.y-=s.v;if(s.y<0)s.y=1;g.beginPath();g.arc(s.x*W,s.y*H,s.r,0,7);g.fillStyle='rgba('+s.c+','+s.a+')';g.shadowBlur=5;g.shadowColor='rgba('+s.c+',.7)';g.fill();}g.shadowBlur=0;requestAnimationFrame(bg);})();})();
requestAnimationFrame(reactorLoop);
setInterval(refresh,Math.max(1500,__INTERVAL__*1000));
refresh();
</script>
</body>
</html>"""


def json_for_script(obj) -> str:
    """JSON safe to embed inside a <script> element (no raw HTML specials)."""
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def html_text(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def render_html(state: dict, port: int, interval: float) -> str:
    page = HTML_TEMPLATE
    page = page.replace("__STATE_JSON__", json_for_script(state))
    page = page.replace("__PORT__", str(port))
    page = page.replace("__INTERVAL__", str(interval))
    page = page.replace("__VERSION__", html_text(VERSION))
    page = page.replace("__ROOT_NAME__", html_text(state.get("root_name", "repo")))
    return page


# ----------------------------------------------------------------------------
# app state + output writing
# ----------------------------------------------------------------------------
def atomic_write_text(path: str, content: str):
    """Publish a complete snapshot or raise; never report a stale file as fresh."""
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.islink(path) or os.path.islink(parent):
        raise OSError("Refusing a symlinked GIT_REAL output destination")
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=parent,
                                         prefix=".gitreal-", delete=False) as fh:
            temp_path = fh.name
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp_path, path)
        temp_path = None
    finally:
        if temp_path is not None:
            os.unlink(temp_path)  # Only our own unpublished temporary file.


class App:
    def __init__(self, root: str, port: int, interval: float):
        self.repo = GitRepo(root)
        self.root = self.repo.root
        self.port = port
        self.interval = interval
        self.outdir = os.path.join(self.root, OUTPUT_DIRNAME)
        if os.path.islink(self.outdir):
            raise OSError("Refusing a symlinked GIT_REAL output directory")
        self.config = self._load_config()
        self.state = {}
        self.lock = threading.Lock()
        os.makedirs(self.outdir, exist_ok=True)
        # make our own output dir self-ignoring so it never pollutes the tree
        gi = os.path.join(self.outdir, ".gitignore")
        if not os.path.exists(gi):
            try:
                with open(gi, "w") as fh:
                    fh.write("*\n")
            except Exception:  # noqa: BLE001
                pass

    def _config_path(self):
        return os.path.join(self.outdir, "config.json")

    def _load_config(self):
        p = os.path.join(self.root, OUTPUT_DIRNAME, "config.json")
        if os.path.isfile(p):
            try:
                with open(p) as fh:
                    value = json.load(fh)
                    return value if isinstance(value, dict) else {}
            except Exception:  # noqa: BLE001
                pass
        return {}

    def _save_config(self):
        try:
            with open(self._config_path(), "w") as fh:
                json.dump(self.config, fh, indent=2)
        except Exception:  # noqa: BLE001
            pass

    def rescan(self):
        with self.lock:
            self.state = build_state(self.repo, self.config)
            self._write_outputs()
            return self.state

    def _write_outputs(self):
        atomic_write_text(os.path.join(self.outdir, "git-real.json"),
                          json.dumps(self.state, indent=2) + "\n")
        if not self.config.get("quick"):
            atomic_write_text(os.path.join(self.outdir, "git-real.html"),
                              render_html(self.state, self.port, self.interval))

    def get_state(self):
        with self.lock:
            return self.state


# ----------------------------------------------------------------------------
# HTTP server
# ----------------------------------------------------------------------------
def make_handler(app: App):
    import urllib.parse

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            port = self.server.server_port
            hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if port == 80:
                hosts.update({"127.0.0.1", "localhost"})
            host_values = self.headers.get_all("Host", [])
            origins = self.headers.get_all("Origin", [])
            if (len(host_values) != 1 or host_values[0].strip().lower() not in hosts
                    or len(origins) > 1
                    or (origins and origins[0].strip().lower() not in {"http://" + h for h in hosts})):
                self._send(403, json.dumps({"error": "local dashboard origin required"}))
                return
            try:
                parsed = urllib.parse.urlsplit(self.path)
            except ValueError:
                self._send(400, json.dumps({"error": "invalid request target"}))
                return
            if parsed.scheme or parsed.netloc or "#" in self.path:
                self._send(404, json.dumps({"error": "not found"}))
            elif parsed.path in ("/", "/index.html"):
                self._send(200, render_html(app.get_state(), port, app.interval), "text/html; charset=utf-8")
            elif parsed.path == "/api/state":
                self._send(200, json.dumps(app.get_state()))
            else:
                self._send(404, json.dumps({"error": "not found"}))

        # Read-only dashboard: no write endpoints or cross-origin permission.

    return Handler


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ----------------------------------------------------------------------------
# watchers
# ----------------------------------------------------------------------------
def _should_ignore_event(path: str) -> bool:
    norm = path.replace("\\", "/")
    return ("/.git/" in norm or norm.endswith("/.git")
            or f"/{OUTPUT_DIRNAME}/" in norm or norm.endswith(f"/{OUTPUT_DIRNAME}"))


def start_watchdog(app: App):
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler

    timer = {"t": None}
    stopped = threading.Event()
    timer_lock = threading.Lock()

    def debounced():
        with timer_lock:
            if stopped.is_set():
                return
        # A rescan already admitted here may finish after stop; cancellation
        # cannot roll back an in-flight observation or publication.
        app.rescan()

    class H(FileSystemEventHandler):
        def on_any_event(self, event):
            if _should_ignore_event(getattr(event, "src_path", "")):
                return
            with timer_lock:
                if stopped.is_set():
                    return
                if timer["t"]:
                    timer["t"].cancel()
                timer["t"] = threading.Timer(DEBOUNCE_SECONDS, debounced)
                timer["t"].daemon = True
                timer["t"].start()

    obs = Observer()
    observer_stop, observer_join = obs.stop, obs.join

    def stop():
        with timer_lock:
            stopped.set()
            if timer["t"]:
                timer["t"].cancel()
        observer_stop()

    def join(timeout=None):
        deadline = None if timeout is None else time.monotonic() + max(0, timeout)
        observer_join(timeout=timeout)
        with timer_lock:
            pending = timer["t"]
        if pending is not None:
            remaining = None if deadline is None else max(0, deadline - time.monotonic())
            try:
                pending.join(timeout=remaining)
            except RuntimeError:
                pass  # A timer whose start failed has no running thread to join.

    obs.stop, obs.join = stop, join
    try:
        obs.schedule(H(), app.root, recursive=True)
        obs.daemon = True
        obs.start()
    except BaseException:
        obs.stop()
        try:
            obs.join(timeout=2)
        except RuntimeError:
            pass  # The observer itself may not have started.
        raise
    return obs


def start_polling(app: App, stop_event: threading.Event):
    def loop():
        while not stop_event.is_set():
            try:
                # The full builder owns filter/storage admission. A raw status
                # shortcut could execute a filter before that boundary is checked.
                app.rescan()
            except Exception:  # noqa: BLE001
                pass
            stop_event.wait(app.interval)
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


# ============================================================================
# FLEET MODE  (multi-repo command center)  --  the 8-12 worktree wall
# ============================================================================
SKIP_WALK_DIRS = JUNK_DIR_NAMES | {".git", OUTPUT_DIRNAME, ".hg", ".svn", ".idea"}


def load_registry_repo_paths(repos_file: str, *, relative_root: str | None = None) -> list[str]:
    """Load explicit fleet authority; malformed entries never widen discovery."""
    fd = os.open(repos_file, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("repos file must be a regular JSON file")
        with os.fdopen(fd, encoding="utf-8") as fh:
            fd = None
            data = json.load(fh)
    finally:
        if fd is not None:
            os.close(fd)
    paths, seen = [], set()

    def add(raw):
        if not isinstance(raw, str) or not raw or "\0" in raw:
            raise ValueError("repository paths must be nonempty strings without NUL")
        expanded = os.path.expanduser(raw)
        if relative_root is not None and not os.path.isabs(expanded):
            expanded = os.path.join(relative_root, expanded)
        path = os.path.abspath(expanded)
        if path not in seen:
            seen.add(path)
            paths.append(path)

    if isinstance(data, dict) and "repositories" in data:
        if not isinstance(data["repositories"], list):
            raise ValueError("repositories must be a list")
        for row in data["repositories"]:
            if not isinstance(row, dict):
                raise ValueError("repository entries must be objects")
            enabled = row.get("discovery_enabled", True)
            if not isinstance(enabled, bool):
                raise ValueError("discovery_enabled must be boolean")
            if enabled:
                add(row.get("physical_location"))
        return paths
    if isinstance(data, dict) and isinstance(data.get("repos"), list):
        for raw in data["repos"]:
            add(raw)
        return paths
    raise ValueError("repos file must contain repositories[] or repos[]")


def discover_all_git(root: str, max_depth: int = 4, errors: list | None = None) -> list[str]:
    """Bounded git discovery that keeps descending into nested repositories.

    This is a drift signal, not fleet authority. It records every `.git` found
    up to max_depth instead of stopping at the first nested repository. Given an
    `errors` list, a folder below the root that cannot be read is recorded there
    and the rest of the walk continues; without one, it fails the walk.
    """
    root = os.path.abspath(root)
    found, seen = [], set()
    base = root.rstrip(os.sep).count(os.sep)
    def walk_error(error):
        below_root = os.path.abspath(error.filename or root) != root
        # A directory removed mid-walk (temp or build output) held nothing left
        # to discover. Any other error, or a missing root, still fails the read.
        if isinstance(error, (FileNotFoundError, NotADirectoryError)) and below_root:
            return
        if errors is not None and below_root:
            errors.append(str(error))
            return
        raise error

    for dirpath, dirnames, filenames in os.walk(root, onerror=walk_error):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base
        if depth > max_depth:
            dirnames[:] = []
            continue
        has_git = ".git" in dirnames or ".git" in filenames
        # Folders past max_depth are never examined, so they are not opened either.
        dirnames[:] = [] if depth >= max_depth else [d for d in dirnames if d not in SKIP_WALK_DIRS]
        if has_git:
            p = os.path.abspath(dirpath)
            if p not in seen:
                seen.add(p)
                found.append(p)
    return found


def registry_fleet_paths(root: str, registered: list[str], max_depth: int = 4,
                         discover_drift: bool = True) -> dict:
    """Use registered paths as fleet authority and disk discovery as drift.

    A folder the drift sweep cannot read is listed in discovery_errors; the rest
    of the sweep still runs. An unreadable fleet root still raises.
    """
    present = []
    missing = []
    seen = set()
    for raw in registered:
        path = os.path.abspath(raw)
        if path in seen:
            continue
        seen.add(path)
        if os.path.exists(os.path.join(path, ".git")):
            present.append(path)
        else:
            missing.append(path)
    discovery_errors = []
    disk = ([os.path.abspath(p) for p in discover_all_git(root, max_depth=max_depth, errors=discovery_errors)]
            if discover_drift else [])
    registered_set = set(present) | set(missing)
    unregistered = [p for p in disk if p not in registered_set]
    return {
        "registered": list(seen),
        "present": present,
        "missing": missing,
        "disk": disk,
        "drift_missing": missing,
        "drift_unregistered": unregistered,
        "discovery_errors": discovery_errors,
    }


def drift_discovery_note(errors: list[str]) -> str:
    """One read error naming what the drift sweep could not open."""
    more = f" (+{len(errors) - 1} more unreadable folders)" if len(errors) > 1 else ""
    return "Drift discovery incomplete: " + errors[0] + more


def discover_repos(root: str, max_depth: int = 4, pinned=None) -> list[str]:
    """Walk `root` (bounded depth) collecting git repos.

    If `root` is itself a git repo, it is recorded AND discovery keeps descending
    to find nested/embedded repos - the workspace-of-repos case (a monorepo root
    full of independent repositories). Nested repos are recorded but not descended
    into. Previously the walk halted at the first `.git`, so a repo-root returned
    only itself and every nested standalone was invisible.
    """
    root = os.path.abspath(root)
    found, seen = [], set()

    # <root>/.gitreal-fleet-ignore: a gitignore for the FLEET SCAN. One relative
    # path per line, '#' comments. A listed repo is invisible to discovery -- for
    # example, local archives. A parent can ignore all its nested repositories
    # in .gitignore while still wanting to see them in the fleet.
    fleet_ignored = set()
    try:
        with open(os.path.join(root, ".gitreal-fleet-ignore"), encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    fleet_ignored.add(os.path.abspath(os.path.join(root, line)))
    except FileNotFoundError:
        pass

    def add(path):
        p = os.path.abspath(path)
        if p not in seen and p not in fleet_ignored:
            seen.add(p)
            found.append(p)

    if pinned:
        for p in pinned:
            p = os.path.expanduser(p)
            pp = p if os.path.isabs(p) else os.path.join(root, p)
            if os.path.isdir(pp) and os.path.exists(os.path.join(pp, ".git")):
                add(pp)

    base = root.rstrip(os.sep).count(os.sep)
    def walk_error(error):
        # Same rule as discover_all_git: a vanished directory is not a read failure.
        if (isinstance(error, (FileNotFoundError, NotADirectoryError))
                and os.path.abspath(error.filename or root) != root):
            return
        raise error

    for dirpath, dirnames, filenames in os.walk(root, onerror=walk_error):
        if os.path.abspath(dirpath) in fleet_ignored:
            dirnames[:] = []
            continue
        depth = dirpath.rstrip(os.sep).count(os.sep) - base
        if depth > max_depth:
            dirnames[:] = []
            continue
        if depth >= max_depth:
            # Folders past max_depth are never examined, so they are not opened either.
            subdirs, dirnames[:] = dirnames[:], []
            if ".git" in subdirs or ".git" in filenames:
                add(dirpath)
            continue
        if ".git" in dirnames or ".git" in filenames:
            add(dirpath)
            if os.path.abspath(dirpath) == root:
                # workspace root that is itself a repo: keep scanning for nested repos
                dirnames[:] = [d for d in dirnames
                               if d != ".git" and d not in SKIP_WALK_DIRS]
                continue
            dirnames[:] = []            # a nested repo: record it, don't descend
            continue
        dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
    return found


def repo_summary(path: str, config: dict) -> dict:
    repo = GitRepo(path)
    state = build_state(repo, config)
    sc, st = state.get("scores", {}), state.get("status", {})
    read_complete = state.get("read_complete") is True
    read_errors = [e for e in (state.get("read_errors") or []) if e]
    if read_errors:
        read_complete = False
    if not read_complete and not read_errors:
        read_errors = ["Repository inventory incomplete"]
    return {
        "name": state.get("root_name"), "path": path, "is_repo": state.get("is_repo"),
        "branch": "(detached)" if st.get("detached") else st.get("branch"),
        "safe_commit": sc.get("safe_commit"), "safe_commit_label": sc.get("safe_commit_label"),
        "safe_commit_band": sc.get("safe_commit_band"),
        "safe_delete": sc.get("safe_delete"), "safe_delete_label": sc.get("safe_delete_label"),
        "safe_delete_band": sc.get("safe_delete_band"),
        "read_complete": read_complete,
        "read_errors": read_errors,
        "refs_fingerprint": state.get("refs_fingerprint"),
        "head_oid": st.get("oid"),
        "refs": state.get("refs", {}),
        "upstream": st.get("upstream"),
        "error": "; ".join(read_errors) if not read_complete and read_errors else None,
        "dirty_files": None if not read_complete else len(state.get("files", [])),
        "side_branches": len(state.get("side_branches", [])) if read_complete else None,
        "unpushed": state.get("unpushed_commit_count") if read_complete else None,
        "ahead": st.get("ahead") if read_complete else None,
        "behind": st.get("behind") if read_complete else None,
        "stashes": len(state.get("stashes", [])) if read_complete else None,
        "stash_summary": state.get("stash_summary", {}),
        "topology": state.get("topology", {}).get("kind"),
        "embedded": state.get("topology", {}).get("kind") == "tracked_inside_parent",
        "remotes_detail": state.get("remotes_detail", []),
        "push_weight": {
            "pack_human": state.get("push_weight", {}).get("pack_human"),
            "heavy": state.get("push_weight", {}).get("heavy", False),
        },
        "last_commit": state.get("last_commit"),
        "worktrees": len(state.get("worktrees", [])) if read_complete else None,
        "extra_worktree_count": state.get("extra_worktree_count") if read_complete else None,
        "hidden_path_count": len(state.get("index_inventory", {}).get("hidden_paths", [])) if read_complete else None,
        "schema_version": state.get("schema_version"),
        "generated_at": state.get("generated_at"),
        "actions": state.get("actions", {}), "closeout": state.get("closeout", {}),
        "object_storage": state.get("object_storage", {}),
        "main_equals_origin_main": state.get("main_equals_origin_main"),
        "hooks": _hook_verdict(path) if read_complete else {
            "read_complete": False, "read_errors": ["Repository inspection refused; hooks not inspected"],
            "core_hooks_path": None, "hooks_dir": None, "pre_commit": None, "pre_push": None,
        },
    }


def _worktree_count(repo: GitRepo) -> int | None:
    out, rc, _ = repo._run("worktree", "list")
    if rc != 0 or not out.strip():
        return None
    return len([line for line in out.splitlines() if line.strip()])


def _hook_verdict(path: str) -> dict:
    """Report hook-file presence; never execute hooks or hide metadata failures."""
    repo = GitRepo(path)
    hooks_path_out, rc, err = repo._run("config", "--get", "core.hooksPath")
    unknown = {"read_complete": False, "read_errors": [], "core_hooks_path": None,
               "hooks_dir": None, "pre_commit": None, "pre_push": None}
    if rc not in (0, 1):
        unknown["read_errors"] = ["Hook configuration unavailable: " + err]
        return unknown
    hooks_path = hooks_path_out.strip() if rc == 0 else ""
    resolved, rrc, err = repo._run("rev-parse", "--git-path", "hooks")
    if rrc != 0 or not resolved.strip():
        unknown["read_errors"] = ["Hook directory unavailable: " + err]
        return unknown
    resolved = resolved.strip()
    if not os.path.isabs(resolved):
        resolved = os.path.join(path, resolved)
    return {
        "read_complete": True, "read_errors": [],
        "core_hooks_path": hooks_path or None, "hooks_dir": resolved,
        "pre_commit": os.path.isfile(os.path.join(resolved, "pre-commit"))
        and os.access(os.path.join(resolved, "pre-commit"), os.X_OK),
        "pre_push": os.path.isfile(os.path.join(resolved, "pre-push"))
        and os.access(os.path.join(resolved, "pre-push"), os.X_OK),
    }


def _invalidate_fleet_row(row, reason):
    row = dict(row)
    row.update(read_complete=False, error="; ".join(dict.fromkeys(filter(None, (row.get("error"), reason)))),
               read_errors=list(dict.fromkeys([*(row.get("read_errors") or []), reason])))
    for key in ("safe_commit", "safe_delete", "safe_commit_label", "safe_delete_label",
                "safe_commit_band", "safe_delete_band", "dirty_files", "side_branches", "unpushed",
                "ahead", "behind", "stashes", "worktrees", "extra_worktree_count", "hidden_path_count",
                "main_equals_origin_main"):
        row[key] = None
    row["actions"] = {k: dict(v, safe=False, decision="BLOCK", reasons=[reason])
                      if isinstance(v, dict) else v for k, v in (row.get("actions") or {}).items()}
    closeout = dict(row.get("closeout") or {})
    closeout.update(status="unknown", local_state_complete=False, remaining=[reason])
    for key in list(closeout):
        if key.endswith("_count"):
            closeout[key] = None
    row["closeout"] = closeout
    row["object_storage"] = dict(row.get("object_storage") or {}, complete=False,
                                maintenance_required=None, errors=[reason])
    row["hooks"] = dict(row.get("hooks") or {}, read_complete=False, pre_commit=None,
                       pre_push=None, read_errors=[reason])
    row["stash_summary"] = dict(row.get("stash_summary") or {}, inspection_complete=False,
                               unmerged=None, unknown=None)
    return row


def _repo_is_verified_clean(r: dict) -> bool:
    """Failed or incomplete Git reads are not clean repositories."""
    if r.get("error") or r.get("hidden_path_count"):
        return False
    if r.get("read_complete") is not True:
        return False
    if r.get("is_repo") is not True:
        return False
    dirty = r.get("dirty_files")
    if dirty is None:
        return False
    return dirty == 0


def _fleet_failure_state(root: str, reason: str) -> dict:
    """Expose failed fleet observation instead of keeping an apparently fresh scan."""
    now = datetime.now(timezone.utc).astimezone()
    return {"version": VERSION, "schema_version": SCHEMA_VERSION, "mode": "fleet",
            "root": os.path.abspath(root), "read_complete": False, "read_errors": [reason],
            "generated_at": now.isoformat(timespec="seconds"),
            "generated_at_human": now.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "inventory_scope": "Fleet inventory failed; previous selected repositories are not certified.",
            "totals": {"repos": 0, "unknown_repos": 0, "clean_repos": 0,
                       "total_unpushed": None, "unpushed_total_complete": False}, "repos": []}


def build_fleet_state(
    root: str,
    repo_paths: list[str],
    config: dict,
    workers: int = 8,
    registry_paths: list[str] | None = None,
    summary_reader=None,
    precomputed=None,
) -> dict:
    import concurrent.futures
    if not os.path.isdir(root):
        return _fleet_failure_state(root, "Fleet root is not a readable directory")
    repo_paths = list(dict.fromkeys(os.path.abspath(p) for p in repo_paths))
    repos = [dict(r) for r in precomputed] if precomputed is not None else []
    if precomputed is None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            futs = {ex.submit(summary_reader or repo_summary, p, config): p for p in repo_paths}
            for f in concurrent.futures.as_completed(futs):
                try:
                    repos.append(f.result())
                except Exception as e:  # noqa: BLE001
                    repos.append({
                        "name": os.path.basename(str(futs[f]).rstrip("/")) or str(futs[f]),
                        "path": futs[f],
                        "is_repo": None,
                        "error": str(e),
                        "read_complete": False,
                        "dirty_files": None,
                        "safe_delete": None,
                        "safe_commit": None,
                    })

    def rank(r):
        sd = r.get("safe_delete")
        if r.get("error") or r.get("read_complete") is False or sd is None:
            sd = -1
        return (sd, -(r.get("dirty_files") or 0), r.get("name") or "")
    repos.sort(key=rank)

    # Remote-owner classification is informational only, never a safety exclusion.
    def _owner(r):
        rd = r.get("remotes_detail") or []
        url = rd[0].get("url") if rd else None
        if not url:
            return None
        m = re.search(r"[/:]([^/:]+)/[^/:]+?(?:\.git)?/?$", url)
        return m.group(1).lower() if m else None
    root_abs = os.path.abspath(root)
    ws_owner = next((_owner(r) for r in repos if os.path.abspath(r.get("path", "")) == root_abs), None)
    if ws_owner is None:  # fall back to the most common remote owner
        from collections import Counter
        c = Counter(o for o in (_owner(r) for r in repos) if o)
        ws_owner = c.most_common(1)[0][0] if c else None
    registered = {os.path.abspath(p) for p in (registry_paths or [])}
    for r in repos:
        o = _owner(r)
        r["remote_owner"] = o
        path_abs = os.path.abspath(r.get("path") or "")
        if path_abs in registered:
            # The selected registry takes precedence over inferred organization.
            r["external"] = False
            r["governed_by_registry"] = True
        else:
            r["external"] = bool(o and ws_owner and o != ws_owner)
            r["governed_by_registry"] = False
    # Every explicitly selected repository counts. Inferred remote ownership is
    # informational, never permission to hide a dirty or unreadable repository.
    own = repos

    now = datetime.now(timezone.utc).astimezone()
    totals = {
        "repos": len(repos),
        "unknown_repos": sum(1 for r in own if r.get("read_complete") is not True),
        "unknown_unpushed_repos": sum(1 for r in own if r.get("unpushed") is None),
        "local_closeout_complete_repos": sum(1 for r in own if r.get("closeout", {}).get("local_state_complete") is True),
        "object_maintenance_repos": sum(1 for r in own if (r.get("object_storage") or {}).get("maintenance_required") is True),
        "object_storage_unknown_repos": sum(1 for r in own if (r.get("object_storage") or {}).get("complete") is not True),
        "external_repos": sum(1 for r in repos if r.get("external")),
        # All explicitly selected repositories contribute to the alarm counts.
        "dirty_repos": sum(1 for r in own if r.get("dirty_files")),
        "clean_repos": sum(1 for r in own if _repo_is_verified_clean(r)),
        "total_dirty_files": sum(r.get("dirty_files") or 0 for r in own),
        "total_side_branches": sum(r.get("side_branches") or 0 for r in own),
        "total_unpushed": (sum(r["unpushed"] for r in own)
                           if all(r.get("unpushed") is not None for r in own) else None),
        "known_unpushed": sum(r.get("unpushed") or 0 for r in own),
        "unpushed_total_complete": all(r.get("unpushed") is not None for r in own),
        "total_stashes": sum(r.get("stashes") or 0 for r in own),
        "repos_with_unmerged_stashes": sum(
            1 for r in own if (r.get("stash_summary") or {}).get("unmerged")),
        "embedded_repos": sum(1 for r in own if r.get("embedded")),
        "heavy_repos": sum(1 for r in own if (r.get("push_weight") or {}).get("heavy")),
        "cache_probe_outcomes": {
            "complete": sum(1 for r in own if r.get("cache_probe_outcome") == "complete"),
            "oversized_cooldown": sum(1 for r in own if r.get("cache_probe_outcome") == "oversized_cooldown"),
            "unsupported_input": sum(1 for r in own if r.get("cache_probe_outcome") == "unsupported_input"),
            "other": sum(1 for r in own if r.get("cache_probe_outcome") not in (None, "complete", "oversized_cooldown", "unsupported_input")),
            "validated_hits": sum(1 for r in own if r.get("cache_reuse") == "validated_hit"),
            "full_reads": sum(1 for r in own if r.get("cache_reuse") == "full_read"),
        },
    }
    return {
        "version": VERSION, "mode": "fleet",
        "engine_source_sha256": globals().get("ENGINE_SOURCE_SHA256"),
        "runtime_pid": os.getpid(),
        "schema_version": SCHEMA_VERSION,
        "read_complete": bool(repos) and os.path.isdir(root) and all(r.get("read_complete") is True and not r.get("error") for r in repos),
        "read_errors": (["No readable repositories selected"] if not repos else
                        [r.get("error") or "Repository inventory incomplete" for r in repos if r.get("read_complete") is not True or r.get("error")]),
        "inventory_scope": "Selected repositories only; bounded discovery or an explicit registry, not every excluded directory.",
        "generated_at": now.isoformat(timespec="seconds"),
        "generated_at_human": now.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "root": os.path.abspath(root), "totals": totals, "repos": repos,
    }


FLEET_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GIT_REAL · FLEET</title>
<style>
:root{
  /* Dashboard — remapped by MEANING, not hue. */
  --void:#06070d; --cyan:#c9f24d; --green:#c9f24d; --electric:#c9f24d; --git:#8b6cff;
  --ice:#c9f24d; --amber:#8b6cff; --bad:#ff5f56; --bad-deep:#ff5f56; --grey:#5d6480;
  --ink:#eef0f6; --muted:#8b90a6;
  --glass:#0f1220; --line:#1e2338; --gline:#2b3352;
  --good:#c9f24d; --warn:#8b6cff;
  --lift:none;
  --blue:#c9f24d; --blue-bright:#c9f24d; --panel:#0f1220; --panel2:#141829;
  --signal:#c9f24d; --infer:#8b6cff; --unknown:#5d6480; --alert:#ff5f56; --faint:#565d75;
  --mono:ui-monospace,'SF Mono','JetBrains Mono',Menlo,Consolas,monospace;
  --sans:'Archivo','Inter',system-ui,-apple-system,sans-serif;
}

:root{--void:#01010E;--cyan:#09E1E5;--green:#02EAA3;--electric:#0A96FA;--git:#0156EE;--ice:#65D8ED;
--amber:#FFB020;--bad:#FF3B5C;--bad-deep:#FF5A6E;--grey:#7888a8;--ink:#e7eefb;--muted:#9fb0cf;
--glass:rgba(10,20,42,.62);--line:rgba(120,190,255,.16);--gline:rgba(120,190,255,.2);
--good:#02EAA3;--warn:#FFB020;--blue:#0A96FA;--blue-bright:#25d0f7;--panel:var(--glass);
--lift:0 22px 46px rgba(0,0,0,.6);
--mono:'SF Mono','JetBrains Mono',ui-monospace,Menlo,Consolas,monospace;--sans:var(--mono);}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--void);color:var(--ink);font-family:var(--mono);font-size:14px;padding:22px;min-height:100vh;position:relative;letter-spacing:.01em}
.aurora{position:fixed;inset:-25%;z-index:0;filter:blur(86px);opacity:.32;pointer-events:none}
.aurora b{position:absolute;border-radius:50%;mix-blend-mode:screen;display:block}
.aurora .b1{width:48vw;height:48vw;background:radial-gradient(circle,#0156EE 0,transparent 66%);top:-14%;left:-8%;animation:f1 23s ease-in-out infinite}
.aurora .b2{width:42vw;height:42vw;background:radial-gradient(circle,#09E1E5 0,transparent 66%);bottom:4%;right:-8%;animation:f2 27s ease-in-out infinite}
.aurora .b3{width:40vw;height:40vw;background:radial-gradient(circle,#02EAA3 0,transparent 66%);bottom:-18%;left:20%;animation:f1 25s ease-in-out infinite}
@keyframes f1{50%{transform:translate(6vw,5vh) scale(1.12)}}
@keyframes f2{50%{transform:translate(-6vw,7vh) scale(1.1)}}
.bgrid{position:fixed;inset:0;z-index:0;pointer-events:none;background:linear-gradient(rgba(10,150,250,.12) 1px,transparent 1px) 0 0/100% 42px,linear-gradient(90deg,rgba(10,150,250,.12) 1px,transparent 1px) 0 0/42px 100%;mask:radial-gradient(circle at 50% 14%,#000 50%,transparent 100%);animation:drift 24s linear infinite}
@keyframes drift{to{background-position:0 42px,42px 0}}
.bscan{position:fixed;inset:0;z-index:0;pointer-events:none;background:repeating-linear-gradient(0deg,rgba(9,225,229,.03) 0 2px,transparent 2px 4px);mix-blend-mode:screen}
.frame{position:fixed;inset:10px;z-index:5;pointer-events:none}
.frame i{position:absolute;width:24px;height:24px;border:2px solid var(--cyan);opacity:.5;filter:drop-shadow(0 0 6px var(--cyan))}
.frame i:nth-child(1){top:0;left:0;border-right:0;border-bottom:0}.frame i:nth-child(2){top:0;right:0;border-left:0;border-bottom:0}
.frame i:nth-child(3){bottom:0;left:0;border-right:0;border-top:0}.frame i:nth-child(4){bottom:0;right:0;border-left:0;border-top:0}
h1,h2{font-family:var(--mono);margin:0;letter-spacing:.05em}
.clip{clip-path:none}
.wrap{max-width:1340px;margin:0 auto;position:relative;z-index:2}
header{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:16px}
.logo{font-family:var(--mono);font-size:23px;font-weight:800;letter-spacing:.12em;color:#fff;text-shadow:0 0 22px rgba(9,225,229,.7)}
.logo b{color:var(--green);text-shadow:0 0 20px rgba(2,234,163,.9)}
.tag{color:var(--muted);font-size:12px;font-family:var(--mono)}
.slogan{font-family:var(--mono);font-size:12px;color:var(--ice);margin-left:auto;opacity:.85}
.totals{display:grid;grid-template-columns:repeat(auto-fit,minmax(132px,1fr));gap:12px;margin-bottom:18px}
.tcard{background:var(--glass);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border:1px solid var(--gline);border-radius:13px;padding:13px 15px;box-shadow:var(--lift),inset 0 1px 0 rgba(255,255,255,.08)}
.tcard .n{font-family:var(--mono);font-size:27px;font-weight:800;color:#fff;line-height:1;text-shadow:0 0 16px rgba(9,225,229,.4)}
.tcard .l{color:var(--muted);font-size:10.5px;font-family:var(--mono);text-transform:uppercase;letter-spacing:.08em;margin-top:5px}
.tcard.alert .n{color:var(--bad);text-shadow:0 0 16px rgba(255,59,92,.6)}
.tcard.good .n{color:var(--green);text-shadow:0 0 16px rgba(2,234,163,.5)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:15px}
.repo{background:var(--glass);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border:1px solid var(--gline);border-radius:14px;padding:14px 16px;cursor:pointer;transition:.18s;position:relative;box-shadow:var(--lift),inset 0 1px 0 rgba(255,255,255,.07)}
.repo:hover{border-color:var(--cyan);transform:translateY(-5px);box-shadow:var(--lift),0 0 28px rgba(9,225,229,.28)}
.repo.has-secret{border-color:rgba(255,59,92,.6);box-shadow:var(--lift),0 0 22px rgba(255,59,92,.35);animation:edge 1.3s ease-in-out infinite}
@keyframes edge{50%{box-shadow:var(--lift),0 0 36px rgba(255,59,92,.6)}}
.repo.clean{opacity:.92;border-left:2px solid rgba(2,234,163,.45)}
.repo.dirty{border-left:2px solid rgba(255,176,32,.6)}
.repo.external{opacity:.42;filter:grayscale(.4)}
.rtop{display:flex;align-items:center;gap:8px;margin-bottom:11px}
.rname{font-family:var(--mono);font-size:14.5px;color:#fff;font-weight:700;word-break:break-all}
.rbranch{font-family:var(--mono);font-size:11px;color:var(--ice);margin-left:auto;white-space:nowrap}
.scorebar{display:flex;gap:10px;margin-bottom:11px}
.sc{flex:1;background:rgba(2,9,22,.5);border:1px solid var(--line);border-radius:9px;padding:8px 9px;text-align:center}
.sc .v{font-family:var(--mono);font-size:22px;font-weight:800;line-height:1}
.sc .k{font-size:8.5px;color:var(--muted);font-family:var(--mono);text-transform:uppercase;letter-spacing:.08em;margin-top:4px}
.go{color:var(--good)}.caution{color:var(--warn)}.stop{color:var(--bad)}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{font-family:var(--mono);font-size:9.5px;font-weight:700;padding:2px 8px;border-radius:20px;letter-spacing:.04em;background:rgba(120,136,168,.14);color:var(--muted);border:1px solid rgba(120,136,168,.3)}
.chip.dirty{background:rgba(255,176,32,.14);color:var(--amber);border-color:rgba(255,176,32,.5)}
.chip.secret{background:var(--bad);color:#fff;border-color:var(--bad);box-shadow:0 0 12px rgba(255,59,92,.6);animation:blink 1.1s steps(2,start) infinite}
.chip.branch{background:rgba(9,225,229,.14);color:var(--cyan);border-color:rgba(9,225,229,.5)}
.chip.push{background:rgba(184,139,224,.14);color:#c4a0e8;border-color:rgba(184,139,224,.4)}
@keyframes blink{50%{opacity:.25}}
.tri{color:var(--bad-deep);animation:blink 1s steps(2,start) infinite}
.empty{color:var(--muted);font-style:italic;padding:30px;text-align:center;font-family:var(--mono)}
.foot{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;font-family:var(--mono);margin-top:20px;flex-wrap:wrap;gap:8px}
.live{display:inline-flex;align-items:center;gap:6px}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--cyan);box-shadow:0 0 10px var(--cyan);animation:pulse 1.6s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:.35}50%{opacity:1}}
.modal{position:fixed;inset:0;background:rgba(1,3,12,.8);backdrop-filter:blur(6px);display:none;align-items:flex-start;justify-content:center;padding:40px 16px;overflow:auto;z-index:50}
.modal.open{display:flex}
.sheet{background:var(--glass);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);border:1px solid var(--gline);border-radius:18px;max-width:760px;width:100%;padding:24px;box-shadow:var(--lift)}
.sheet h2{color:#fff;font-size:17px;margin-bottom:6px;text-shadow:0 0 16px rgba(9,225,229,.5)}
.sheet .mpath{font-family:var(--mono);font-size:11px;color:var(--muted);word-break:break-all;margin-bottom:14px}
.reasons{list-style:none;padding:0;margin:8px 0}
.reasons li{padding:3px 0 3px 14px;position:relative;font-size:12.5px;color:#c4d2e6}
.reasons li::before{content:'\203a';position:absolute;left:0;color:var(--cyan)}
.flist{list-style:none;padding:0;margin:6px 0;max-height:240px;overflow:auto}
.flist li{display:flex;gap:8px;padding:5px 4px;border-bottom:1px solid rgba(255,255,255,.06);font-size:12px}
.badge{font-family:var(--mono);font-size:9px;font-weight:700;padding:2px 7px;border-radius:5px}
.b-dirty{background:rgba(10,150,250,.16);color:var(--electric)}.b-staged{background:rgba(2,234,163,.14);color:var(--green)}
.b-new{background:rgba(9,225,229,.14);color:var(--cyan)}.b-junk{background:rgba(120,136,168,.14);color:var(--grey)}
.b-secret{background:var(--bad);color:#fff}.b-conflict{background:rgba(255,59,92,.16);color:var(--bad)}
.fpath{font-family:var(--mono);word-break:break-all}
.closex{float:right;cursor:pointer;color:var(--muted);font-family:var(--mono);font-size:20px}
.subhdr{font-family:var(--mono);font-size:11px;color:var(--ice);text-transform:uppercase;letter-spacing:.08em;margin:14px 0 4px}
@media(max-width:640px){.totals{grid-template-columns:repeat(3,1fr)}.grid{grid-template-columns:1fr}}

/* ===== Dashboard skin — appended override. Instrument behaviour untouched.
   Aurora blobs, the blue drift grid and the scanline wash were the old identity.
   the current layout uses a flat background, hard edges, mono data, grotesk headings. ===== */
.aurora,.bgrid,.bscan{display:none!important}
body{background:var(--void)!important;font-family:var(--mono)!important}
.panel,.card,.tcard,.repo,.wrap>section{
  background:var(--panel)!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important;
  border:1px solid var(--line)!important;border-radius:0!important;box-shadow:none!important}
h1,h2,h3,.brand,.title{font-family:var(--sans)!important;font-weight:800!important;letter-spacing:-.03em!important}
button,.btn,.pill,.chip,.badge,input,select,.dial,.tcard,.card{border-radius:0!important}
.pill,.chip,.badge{background:transparent!important;box-shadow:none!important;font-family:var(--mono)!important}
/* Status keeps meaning: clean burns, attention glows cold, unsafe is coral. */
.go{color:var(--signal)!important}
.caution{color:var(--infer)!important}
.stop,.tri{color:var(--alert)!important}
.chip.secret,.b-secret{background:var(--alert)!important;color:#0a0c05!important;box-shadow:none!important;border-color:var(--alert)!important}
.b-conflict{background:color-mix(in srgb,var(--alert) 14%,transparent)!important;color:var(--alert)!important;border-color:var(--alert)!important}
button.warn{background:var(--infer)!important;color:#0a0c05!important;box-shadow:none!important}
.dial .num{color:var(--ink)!important;text-shadow:none!important}
.tcard.alert .n{color:var(--alert)!important;text-shadow:none!important}
*{text-shadow:none!important}

/* Chip + row accents were still on the old amber/cyan/purple rgba values. */
.repo.dirty{border-left:2px solid var(--infer)!important}
.chip{background:transparent!important;border:1px solid var(--line)!important;color:var(--faint)!important;border-radius:0!important}
.chip.dirty{background:color-mix(in srgb,var(--infer) 12%,transparent)!important;color:var(--infer)!important;border-color:color-mix(in srgb,var(--infer) 50%,var(--line))!important}
.chip.branch{background:color-mix(in srgb,var(--signal) 10%,transparent)!important;color:var(--signal)!important;border-color:color-mix(in srgb,var(--signal) 45%,var(--line))!important}
.chip.push{background:color-mix(in srgb,var(--unknown) 14%,transparent)!important;color:var(--unknown)!important;border-color:color-mix(in srgb,var(--unknown) 50%,var(--line))!important}
</style></head><body>
<div class="aurora"><b class="b1"></b><b class="b2"></b><b class="b3"></b></div>
<div class="bgrid"></div><div class="bscan"></div>
<div class="frame"><i></i><i></i><i></i><i></i></div>
<div class="wrap">
  <header>
    <span class="logo">GIT<b>_</b>REAL</span><span class="tag">v__VERSION__ · FLEET command center</span>
    <span class="slogan">__REPO_COUNT__ repos · one wall · zero confusion</span>
  </header>
  <div class="totals" id="totals"></div>
  <div class="grid" id="grid"></div>
  <div class="foot">
    <span class="live"><span id="health">saved snapshot</span> · assembled <span id="updated"></span> · <span id="age">age unknown</span></span>
    <span id="rootp"></span>
  </div>
</div>
<div class="modal" id="modal"><div class="sheet clip" id="sheet"></div></div>
<script>
const EMBEDDED=__STATE_JSON__;const PORT=__PORT__;let STATE=EMBEDDED;let LIVE=false;
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function bc(b){return b==='GO'?'go':b==='CAUTION'?'caution':'stop';}
function tcard(n,l,cls){return `<div class="tcard ${cls||''}"><div class="n">${n}</div><div class="l">${l}</div></div>`;}
function ageLabel(value){const at=Date.parse(value||''),delta=Date.now()-at;return Number.isFinite(at)&&delta>=-1000?`${Math.max(0,Math.floor(delta/1000))}s ago`:'unknown';}
function updateAge(){const s=STATE;document.getElementById('age').textContent=`oldest full read ${ageLabel(s.oldest_full_read_at)} · oldest check ${ageLabel(s.oldest_check_at)}`;}
function overdue(r){const t=Date.parse(r.last_checked_at||''),delta=Date.now()-t;return !Number.isFinite(t)||delta>__INTERVAL__*1000||delta < -1000;}
const renderedHtml=new WeakMap();
function setHtml(element,value){if(renderedHtml.get(element)!==value){element.innerHTML=value;renderedHtml.set(element,value);}}
let repoViews=new Map();
function setRepos(element,repos,cards){
 renderedHtml.delete(element);
 const next=new Map();
 cards.forEach((html,i)=>{
   const key=repos[i].path||String(i),previous=repoViews.get(key);
   let view=previous;
   if(!view||view.html!==html){
     const template=document.createElement('template');template.innerHTML=html;
     view={html,node:template.content.firstElementChild};
     if(previous&&previous.node.parentNode===element)element.replaceChild(view.node,previous.node);
   }
   next.set(key,view);
   if(element.children[i]!==view.node)element.insertBefore(view.node,element.children[i]||null);
 });
 const retained=new Set([...next.values()].map(view=>view.node));
 for(const child of [...element.children])if(!retained.has(child))element.removeChild(child);
 repoViews=next;
}
let overdueView='';
function tick(){const next=(STATE.repos||[]).map(overdue).join(',');if(next!==overdueView)render();else updateAge();tickDetail();}
function render(){
 const s=STATE,all=s.repos||[];let t=s.totals||{};
 const hasOverdue=all.some(overdue);
 const subset=(t.unknown_repos||hasOverdue)?'known ':'';
 if(hasOverdue){const known=all.filter(r=>!overdue(r)&&r.read_complete===true&&!r.error);
   t={...t,dirty_repos:known.filter(r=>r.dirty_files).length,unknown_repos:all.length-known.length,
      total_dirty_files:known.reduce((n,r)=>n+(r.dirty_files||0),0),total_side_branches:known.reduce((n,r)=>n+(r.side_branches||0),0),
      total_unpushed:null,total_stashes:known.reduce((n,r)=>n+(r.stashes||0),0),
      embedded_repos:known.filter(r=>r.embedded).length,heavy_repos:known.filter(r=>(r.push_weight||{}).heavy).length,
      external_repos:known.filter(r=>r.external).length};}
 const health=[LIVE?'live':'saved snapshot · live refresh unavailable'];
 if(hasOverdue)health.push('repository checks overdue');
 if((s.read_errors||[]).length)health.push('incomplete: '+s.read_errors.join('; '));
 else if(s.read_complete!==true)health.push('incomplete: inventory unknown');
 else if(!hasOverdue)health.push('selected inventory complete');
 document.getElementById('health').textContent=health.join(' · ');
 overdueView=all.map(overdue).join(',');
 setHtml(document.getElementById('totals'),
   tcard(t.repos||0,'repos')+
   tcard(t.dirty_repos||0,'dirty repos',(t.dirty_repos||t.unknown_repos||s.read_complete!==true?'':'good'))+
   tcard(t.total_dirty_files||0,subset+'dirty files')+
   tcard(t.total_side_branches||0,subset+'side branches')+
   tcard(t.total_unpushed==null?'?':t.total_unpushed,'unpushed')+
   tcard(t.unknown_repos||0,'unknown repos',(t.unknown_repos?'alert':''))+
   tcard(t.total_stashes||0,subset+'stashes',(t.repos_with_unmerged_stashes?'alert':''))+
   tcard(t.embedded_repos||0,'embedded',(t.embedded_repos?'alert':''))+
   tcard(t.heavy_repos||0,'heavy repos')+
   tcard(t.external_repos||0,'external'));
 const g=document.getElementById('grid');const repos=s.repos||[];
 if(!repos.length){repoViews=new Map();setHtml(g,'<div class="empty">No git repos found under this root.</div>');}
 else setRepos(g,repos,repos.map((r,i)=>{
   if(r.error||r.read_complete!==true||overdue(r)){
     const errors=[r.error,...(r.read_errors||[]),overdue(r)?'Repository check overdue; current state unknown':''].filter(Boolean);
     const diagnostic=[...new Set(errors)].join('; ')||'Repository inventory incomplete';
     return `<div class="repo clip" onclick="openRepo(${i})"><div class="rtop"><span class="rname">${esc(r.name)}</span>${r.branch?`<span class="rbranch">last observed branch: ${esc(r.branch)}</span>`:''}</div><div class="chips"><span class="chip">Safety unknown · BLOCK</span><span class="chip">${esc(diagnostic)}</span><span class="chip">open fresh diagnostics</span></div></div>`;
   }
   const cls=(r.dirty_files||r.hidden_path_count)?'dirty':'clean';
   let chips='';
   if(r.dirty_files)chips+=`<span class="chip dirty">${r.dirty_files} dirty</span>`;
   if(r.side_branches)chips+=`<span class="chip branch">${r.side_branches} side-branch</span>`;
   if(r.unpushed)chips+=`<span class="chip push">${r.unpushed} unpushed</span>`;
   if(r.unpushed==null)chips+='<span class="chip push">publication unknown</span>';
   if(r.hidden_path_count)chips+=`<span class="chip dirty">${r.hidden_path_count} hidden-index paths</span>`;
   if(r.stashes){const un=(r.stash_summary||{}).unmerged||0;
     chips+=`<span class="chip${un?' secret':' branch'}" title="${un} hold unmerged work">${r.stashes} stash${un?' &middot; '+un+' unmerged':''}</span>`;}
   if(r.embedded)chips+=`<span class="chip branch" title="tracked inside a parent repo - not its own repo">embedded</span>`;
   if((r.push_weight||{}).heavy)chips+=`<span class="chip push" title="heavy pack - slow push/clone">heavy ${esc((r.push_weight||{}).pack_human||'')}</span>`;
   if(r.ahead||r.behind)chips+=`<span class="chip">&#8593;${r.ahead} &#8595;${r.behind}</span>`;
   if(r.external)chips=`<span class="chip" title="different remote owner; still included in safety totals">remote owner · ${esc(r.remote_owner||'unknown')}</span>`+chips;
   if(!chips)chips='<span class="chip" style="color:var(--good)">clean</span>';
   return `<div class="repo clip ${cls}" onclick="openRepo(${i})">
     <div class="rtop"><span class="rname">${esc(r.name)}</span><span class="rbranch">${esc(r.branch||'-')}</span></div>
     <div class="scorebar">
       <div class="sc"><div class="v ${bc(r.safe_commit_band)}">${r.safe_commit==null?'-':r.safe_commit}</div><div class="k">commit</div></div>
       <div class="sc"><div class="v ${bc(r.safe_delete_band)}">${r.safe_delete==null?'-':r.safe_delete}</div><div class="k">discard</div></div>
     </div>
     <div class="chips">${chips}</div></div>`;
 }));
 document.getElementById('updated').textContent=s.generated_at_human||'';
 document.getElementById('rootp').textContent=s.root||'';
 updateAge();
 document.title=`GIT_REAL FLEET · ${t.repos||0} repos`;
}
async function refresh(){try{const r=await fetch(`http://127.0.0.1:${PORT}/api/fleet`,{cache:'no-store'});if(!r.ok)throw Error('refresh failed');const next=await r.json();if(!next||next.schema_version!==2||!Array.isArray(next.repos)||typeof next.read_complete!=='boolean')throw Error('invalid fleet response');STATE=next;LIVE=true;}catch(e){LIVE=false;}render();}
let DETAIL=null,detailRequest=0;
function detailExpired(){return DETAIL&&DETAIL.status==='complete'&&(Date.now()-DETAIL.observedAt>__INTERVAL__*1000||Date.now()-DETAIL.observedAt < -1000);}
function updateDetailAge(){if(DETAIL){const at=DETAIL.observedAt==null?DETAIL.startedAt:DETAIL.observedAt;const age=document.getElementById('detail-age');if(age)age.textContent=ageLabel(new Date(at).toISOString());}}
function tickDetail(){if(!DETAIL)return;if(DETAIL.status==='complete'&&detailExpired()!==DETAIL.renderedExpired)renderDetail();else updateDetailAge();}
function renderDetail(){
 const d=DETAIL;if(!d)return;
 const r=d.repo,st=d.state||{},expired=detailExpired();d.renderedExpired=expired;
 const observed=d.observedAt==null?d.startedAt:d.observedAt;
 const heading=`<span class="closex" onclick="closeModal()">&times;</span><h2>${esc(st.root_name||r.name)}</h2><div class="mpath">${esc(st.root||r.path)}</div><div class="mpath">Observation began ${esc(new Date(observed).toISOString())} · age <span id="detail-age">${ageLabel(new Date(observed).toISOString())}</span></div>`;
 const retry=`<button type="button" onclick="retryDetail()"${d.status==='loading'?' disabled':''}>Retry fresh inspection</button>`;
 const sheet=document.getElementById('sheet');
 if(d.status==='loading'){sheet.innerHTML=heading+'<div class="empty">Inspection loading…</div>'+retry;return;}
 if(d.status==='error'){sheet.innerHTML=heading+`<div class="empty">Inspection failed: ${esc(d.error)}</div>`+retry;return;}
 const errors=[...new Set([...(st.read_errors||[]),st.error].filter(Boolean))].join('; ');
 const complete=st.read_complete===true&&!errors;
 const current=complete&&!expired;
 const health=expired?'Observation overdue; current safety unknown · BLOCK':complete?'Inspection complete':'Inspection incomplete: '+(errors||'inventory unknown');
 const sc=st.scores||{};
 const reasons=(arr)=>`<ul class="reasons">${(arr||[]).map(x=>`<li>${esc(x)}</li>`).join('')||'<li>-</li>'}</ul>`;
 const fl=(st.files||[]).map(f=>{const cm={staged:'b-staged',modified:'b-dirty',new:'b-new',junk:'b-junk',conflict:'b-conflict'}[f.category]||'b-dirty';
   const nm={staged:'STAGED',modified:'DIRTY',new:'NEW',junk:'JUNK',conflict:'CONFLICT'}[f.category]||'DIRTY';
   return `<li><span class="badge ${cm}">${nm}</span><span class="fpath">${esc(f.path)}</span></li>`;}).join('');
 sheet.innerHTML=heading+`<div class="mpath">${esc(health)}</div>`+retry+
   (errors&&expired?`<div class="mpath">Inspection incomplete: ${esc(errors)}</div>`:'')+
   `<div class="scorebar"><div class="sc"><div class="v ${current?bc(sc.safe_commit_band):'stop'}">${current?esc(sc.safe_commit==null?'-':sc.safe_commit):'?'}</div><div class="k">${current?esc(sc.safe_commit_label||'commit'):'current commit safety unknown · BLOCK'}</div></div>
   <div class="sc"><div class="v ${current?bc(sc.safe_delete_band):'stop'}">${current?esc(sc.safe_delete==null?'-':sc.safe_delete):'?'}</div><div class="k">${current?esc(sc.safe_delete_label||'discard'):'current discard safety unknown · BLOCK'}</div></div></div>
   <div class="subhdr">last observed — why safe to commit</div>${reasons(sc.safe_commit_reasons)}
   <div class="subhdr">last observed — why safe to discard</div>${reasons(sc.safe_delete_reasons)}
   <div class="subhdr">last observed working tree (${(st.files||[]).length})</div><ul class="flist">${fl||'<li class="fpath">'+(complete?'clean':'inventory unknown')+'</li>'}</ul>`;
}
async function inspectRepo(r){
 const request=++detailRequest,startedAt=Date.now();
 DETAIL={repo:r,startedAt,observedAt:null,status:'loading',state:null,error:null};
 document.getElementById('modal').classList.add('open');renderDetail();
 try{
   const resp=await fetch(`http://127.0.0.1:${PORT}/api/repo?path=`+encodeURIComponent(r.path),{cache:'no-store'});
   if(!resp.ok)throw Error('detail response unavailable');
   const st=await resp.json();
   if(!st||typeof st.read_complete!=='boolean')throw Error('invalid detail response');
   if(request!==detailRequest)return;
   const generated=Date.parse(st.generated_at||'');
   DETAIL={...DETAIL,state:st,status:'complete',observedAt:Number.isFinite(generated)?Math.min(startedAt,generated):startedAt};
 }catch(e){if(request!==detailRequest)return;DETAIL={...DETAIL,status:'error',error:e.message||'live server unavailable'};}
 renderDetail();
}
async function openRepo(i){const r=(STATE.repos||[])[i];if(r)await inspectRepo(r);}
async function retryDetail(){if(DETAIL&&DETAIL.status!=='loading')await inspectRepo(DETAIL.repo);}
function closeModal(){++detailRequest;DETAIL=null;document.getElementById('modal').classList.remove('open');}
document.getElementById('modal').addEventListener('click',e=>{if(e.target.id==='modal')closeModal();});
render();setInterval(tick,1000);setInterval(refresh,Math.max(1000,Math.min(5000,__INTERVAL__*1000/6)));refresh();
</script></body></html>"""


def render_fleet_html(state: dict, port: int, interval: float) -> str:
    # Substitute the template once so placeholder-looking repository text is data.
    values = {"__STATE_JSON__": json_for_script(state), "__PORT__": str(port),
              "__INTERVAL__": str(interval), "__VERSION__": html_text(VERSION),
              "__REPO_COUNT__": html_text(state.get("totals", {}).get("repos", 0))}
    return re.sub(r"__STATE_JSON__|__PORT__|__INTERVAL__|__VERSION__|__REPO_COUNT__",
                  lambda match: values[match.group(0)], FLEET_HTML)


# Insert at module scope before FleetSummaryCache (and before the __main__ guard).
# The CLI alone should construct this reader. Libraries/tests keep their normal
# synchronous route unless a reader is explicitly supplied.

# Insert at module scope before FleetSummaryCache and the __main__ guard.
# Construct this reader only in the fleet CLI factory.
_FLEET_PROCESS_STOPPING = False
_FLEET_PROCESS_IN_TASK = False
_FLEET_PROCESS_CHILDREN = {}
_FLEET_PROCESS_REGISTRY = None
_FLEET_PROCESS_IDENTITY = None
_FLEET_SUBREAPER_LOCK = threading.Lock()
_FLEET_SUBREAPER_STATE = {"users": 0, "previous": False, "libc": None}


class _FleetProcessStopping(BaseException):
    pass


class _FleetProcessRegistry:
    """Small synchronous pipe records, without a crash-sensitive shared lock.

    On POSIX each framed record is below PIPE_BUF and is one atomic write.
    This avoids Queue feeder loss and a killed writer stranding a queue lock.
    """

    def __init__(self, context):
        self._reader, self._writer = context.Pipe(duplex=False)

    def put(self, event):
        payload = json.dumps(event, separators=(",", ":")).encode("ascii")
        if len(payload) > 1024:
            raise RuntimeError("Fleet process ownership record is oversized")
        # Connection.send_bytes combines its four-byte header and this small
        # body into one write. Records stay below Linux's atomic pipe limit.
        self._writer.send_bytes(payload)

    def get(self):
        return json.loads(self._reader.recv_bytes(2048))

    def close(self):
        self._reader.close()
        self._writer.close()


def _fleet_process_identity(pid):
    """Linux start ticks, process group and session; None after disappearance."""
    if not sys.platform.startswith("linux"):
        try:
            return None, os.getpgid(pid), os.getsid(pid)
        except (OSError, AttributeError):
            return None
    try:
        with open("/proc/%s/stat" % pid, encoding="ascii") as fh:
            fields = fh.read().rsplit(")", 1)[1].split()
        return int(fields[19]), int(fields[2]), int(fields[3])
    except (OSError, ValueError, IndexError):
        return None


def _fleet_subreaper(acquire):
    """Adopt crashed workers' Git children; never wait for unrecorded PIDs."""
    if not sys.platform.startswith("linux"):
        return False
    import ctypes
    with _FLEET_SUBREAPER_LOCK:
        state = _FLEET_SUBREAPER_STATE
        if acquire:
            if not state["users"]:
                libc = ctypes.CDLL(None, use_errno=True)
                prior = ctypes.c_int()
                if libc.prctl(37, ctypes.byref(prior), 0, 0, 0) != 0:
                    return False
                if not prior.value and libc.prctl(36, 1, 0, 0, 0) != 0:
                    return False
                state.update(previous=bool(prior.value), libc=libc)
            state["users"] += 1
        elif state["users"]:
            state["users"] -= 1
            if not state["users"] and not state["previous"]:
                state["libc"].prctl(36, 0, 0, 0, 0)
        return True


def _fleet_process_initialize(registry, token):
    """Record a dedicated owned session before accepting any work."""
    import signal
    global _FLEET_PROCESS_STOPPING, _FLEET_PROCESS_IN_TASK
    global _FLEET_PROCESS_REGISTRY, _FLEET_PROCESS_IDENTITY
    _FLEET_PROCESS_STOPPING = _FLEET_PROCESS_IN_TASK = False
    _FLEET_PROCESS_REGISTRY = registry
    if os.name == "posix":
        os.setsid()
    pid = os.getpid()
    observed = _fleet_process_identity(pid)
    if os.name == "posix" and (observed is None or observed[1:] != (pid, pid)):
        raise RuntimeError("Fleet worker session identity cannot be established")
    _FLEET_PROCESS_IDENTITY = token, pid, observed[0] if observed else None

    def stopping(signum, frame):
        global _FLEET_PROCESS_STOPPING
        already_stopping = _FLEET_PROCESS_STOPPING
        _FLEET_PROCESS_STOPPING = True
        _FLEET_READ_LOCAL.deadline = float("-inf")
        if already_stopping or not _FLEET_PROCESS_IN_TASK:
            os._exit(0)
        # Unlike RuntimeError, this bypasses ordinary inventory error handling.
        # subprocess.run catches BaseException to kill/wait its current child;
        # the task's finally then exits instead of returning to the pool queue.
        raise _FleetProcessStopping()

    signal.signal(signal.SIGTERM, stopping)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    registry.put(("worker", token, pid, _FLEET_PROCESS_IDENTITY[2], pid, observed))
    original_popen = subprocess.Popen

    class OwnedPopen(original_popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            _FLEET_PROCESS_CHILDREN[self.pid] = self
            child = _fleet_process_identity(self.pid)
            if os.name == "posix" and (child is None or child[1:] != (pid, pid)):
                self.kill()
                self.wait()
                _FLEET_PROCESS_CHILDREN.pop(self.pid, None)
                raise RuntimeError("Fleet child session identity cannot be established")
            # Registry writes synchronously, without a feeder thread.
            # The parent therefore retains a child identity if this worker
            # crashes after the Git command has actually started.
            registry.put(("child", token, pid, _FLEET_PROCESS_IDENTITY[2], self.pid, child))

        def __exit__(self, *args):
            try:
                return super().__exit__(*args)
            finally:
                if self.returncode is not None:
                    _FLEET_PROCESS_CHILDREN.pop(self.pid, None)

    subprocess.Popen = OwnedPopen


def _fleet_process_cleanup_children():
    children = list(_FLEET_PROCESS_CHILDREN.values())
    for child in children:
        if child.poll() is None:
            try:
                child.kill()
            except ProcessLookupError:
                pass
    until = time.monotonic() + 0.25
    for child in children:
        try:
            child.wait(timeout=max(0.0, until - time.monotonic()))
        except (subprocess.TimeoutExpired, ChildProcessError):
            pass


def _fleet_process_unknown(kind, path, reason):
    actions = {name: {"safe": False, "decision": "BLOCK", "reasons": [reason]}
               for name in ("commit_index", "discard_tracked", "clean_untracked",
                            "clean_ignored", "maintain_objects", *REF_ACTIONS)}
    row = {"path": path, "name": os.path.basename(path.rstrip(os.sep)) or path,
           "root": path, "root_name": os.path.basename(path.rstrip(os.sep)) or path,
           "schema_version": SCHEMA_VERSION, "is_repo": None,
           "read_complete": False, "read_errors": [reason], "error": reason,
           "actions": actions, "scores": {}, "dirty_files": None,
           "closeout": {"local_state_complete": False, "status": "unknown", "remaining": [reason]},
           "object_storage": {"complete": False, "maintenance_required": None, "errors": [reason]}}
    return _invalidate_fleet_row(row, reason) if kind == "summary" else row


def _fleet_process_task(kind, path, config, budget, expected_source_sha):
    """Use imported engine identity; worker budget excludes queue/spawn delay."""
    import copy
    import math
    global _FLEET_PROCESS_IN_TASK
    started_clock = time.monotonic()
    started_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    prior_deadline = getattr(_FLEET_READ_LOCAL, "deadline", None)
    try:
        _FLEET_PROCESS_IN_TASK = True
        if _FLEET_PROCESS_STOPPING:
            raise _FleetProcessStopping()
        if ENGINE_SOURCE_SHA256 != expected_source_sha:
            raise RuntimeError("Fleet worker source differs from the loaded engine; restart the reader")
        if kind not in ("summary", "detail"):
            raise ValueError("Unknown fleet process read kind")
        budget = float(budget)
        if not math.isfinite(budget) or budget <= 0:
            raise ValueError("Fleet observation budget must be finite and positive")
        _FLEET_READ_LOCAL.deadline = started_clock + budget
        job_config = copy.deepcopy(config)
        result = (repo_summary(path, job_config) if kind == "summary"
                  else build_state(GitRepo(path), job_config))
        if time.monotonic() - started_clock > budget:
            raise TimeoutError("Fleet observation work budget exceeded")
        if not isinstance(result, dict):
            raise RuntimeError("Fleet worker returned an invalid observation")
    except Exception as exc:
        result = _fleet_process_unknown(kind, path, str(exc) or type(exc).__name__)
    finally:
        if _FLEET_PROCESS_STOPPING:
            try:
                _fleet_process_cleanup_children()
            finally:
                os._exit(0)
        _FLEET_PROCESS_IN_TASK = False
        if prior_deadline is None:
            if hasattr(_FLEET_READ_LOCAL, "deadline"):
                del _FLEET_READ_LOCAL.deadline
        else:
            _FLEET_READ_LOCAL.deadline = prior_deadline
    completed_clock = time.monotonic()
    return {"row": result, "read_started_at": started_at,
            "read_completed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "started_monotonic": started_clock,
            "read_duration_seconds": max(0.0, completed_clock - started_clock),
            "worker_pid": os.getpid(), "engine_source_sha256": ENGINE_SOURCE_SHA256}


class FleetProcessReader:
    """Spawn pools: 8 summary workers and 2 independent HTTP-detail workers.

    Work budgets are cooperative and begin inside a worker. Queue/result waits
    have no hard deadline: an uninterruptible filesystem syscall may outlast a
    budget. close() separately escalates only recorded owned processes within a
    bounded wait. Linux subreaping lets it also reap Git after a worker crash.
    """

    def __init__(self):
        import multiprocessing
        self._lock = threading.Lock()
        self._registry_lock = threading.Lock()
        self._closed = False
        self._futures = set()
        self._expected_source_sha = ENGINE_SOURCE_SHA256
        self._context = multiprocessing.get_context("spawn")
        self._registry = _FleetProcessRegistry(self._context)
        self._tokens = {}
        self._owned = {}
        self._retired = []
        self._next_ownership_prune = 0.0
        self._subreaper_acquired = _fleet_subreaper(True)
        if sys.platform.startswith("linux") and not self._subreaper_acquired:
            self._registry.close()
            raise RuntimeError("Fleet process cleanup requires Linux child-subreaper support")
        self._summary_pool = self._make_pool("summary")
        self._detail_pool = self._make_pool("detail")

    def _make_pool(self, kind):
        import concurrent.futures
        token = os.urandom(16).hex()
        pool = concurrent.futures.ProcessPoolExecutor(
            max_workers=8 if kind == "summary" else 2,
            mp_context=self._context, initializer=_fleet_process_initialize,
            initargs=(self._registry, token))
        self._tokens[pool] = token
        self._owned[token] = {}
        return pool

    def _drain_registry(self):
        # Bound bookkeeping per pass; each worker publishes before run() can
        # continue, and callers drain while waiting as well as during shutdown.
        with self._registry_lock:
            for _ in range(512):
                try:
                    if not self._registry._reader.poll():
                        break
                    kind, token, worker, worker_start, pid, observed = self._registry.get()
                except (OSError, ValueError, EOFError):
                    break
                observed = tuple(observed) if observed is not None else None
                if observed is None or observed[1:] != (worker, worker):
                    continue
                with self._lock:
                    owners = self._owned.get(token)
                    if owners is None:
                        continue
                    if kind == "worker" and pid == worker and observed[0] == worker_start:
                        owners.setdefault(worker, {"start": worker_start, "members": {}})
                    owner = owners.get(worker)
                    if owner is not None and owner["start"] == worker_start:
                        owner["members"][pid] = observed[0]
            # Retain live/crashed-child anchors, not every already-reaped Git
            # PID over a reader's multi-day lifetime. Leaders remain recorded.
            now = time.monotonic()
            if now >= self._next_ownership_prune:
                self._next_ownership_prune = now + 1.0
                with self._lock:
                    for owners in self._owned.values():
                        for group, owner in owners.items():
                            for pid, start in list(owner["members"].items()):
                                if pid != group and _fleet_process_identity(pid) != (start, group, group):
                                    owner["members"].pop(pid, None)

    @staticmethod
    def _not_started(kind, path, reason):
        return {"row": _fleet_process_unknown(kind, path, reason),
                "read_started_at": None, "read_completed_at": None,
                "started_monotonic": None, "read_duration_seconds": None,
                "worker_pid": None, "engine_source_sha256": None}

    def _replace_broken(self, kind, pool):
        # One replacement per failed generation. The failed read stays unknown;
        # a later scan can recover without restarting the entire observer.
        with self._lock:
            attribute = "_summary_pool" if kind == "summary" else "_detail_pool"
            if self._closed:
                return False
            if getattr(self, attribute) is not pool:
                return True
            self._retired.append(pool)
            setattr(self, attribute, self._make_pool(kind))
        self._shutdown_pools([pool])
        return True

    def _request(self, kind, path, config, budget):
        import concurrent.futures
        import concurrent.futures.process
        import copy
        path = os.path.abspath(path)
        future = pool = None
        try:
            job_config = copy.deepcopy(config)
            with self._lock:
                if self._closed:
                    return self._not_started(kind, path, "Fleet process reader is closed")
                pool = self._summary_pool if kind == "summary" else self._detail_pool
                future = pool.submit(_fleet_process_task, kind, path, job_config,
                                     budget, self._expected_source_sha)
                self._futures.add(future)
            while True:
                self._drain_registry()
                try:
                    return future.result(timeout=0.1)
                except concurrent.futures.TimeoutError:
                    with self._lock:
                        if self._closed:
                            return self._not_started(kind, path, "Fleet process reader is stopping")
        except concurrent.futures.process.BrokenProcessPool as exc:
            replaced = pool is not None and self._replace_broken(kind, pool)
            reason = ("Fleet worker stopped; a replacement is ready for the next read: "
                      if replaced else "Fleet worker stopped while its reader was closing: ")
            return self._not_started(kind, path, reason + str(exc))
        except Exception as exc:
            return self._not_started(kind, path, "Fleet process read failed: " + str(exc))
        finally:
            self._drain_registry()
            if future is not None:
                with self._lock:
                    self._futures.discard(future)

    def summary(self, path, config, budget):
        return self._request("summary", path, config, budget)

    def detail(self, path, config):
        return self._request("detail", path, config, 15.0)["row"]

    def _shutdown_pools(self, pools):
        import signal
        self._drain_registry()
        processes = [process for pool in pools
                     for process in list((getattr(pool, "_processes", None) or {}).values())]
        managers = [getattr(pool, "_executor_manager_thread", None) for pool in pools]
        tokens = {self._tokens[pool] for pool in pools}
        for pool in pools:
            pool.shutdown(wait=False, cancel_futures=True)

        def owners_snapshot():
            self._drain_registry()
            with self._lock:
                return [(group, owner) for token in tokens
                        for group, owner in self._owned[token].items()]

        def signal_owned(signum):
            owners = owners_snapshot()
            if os.name != "posix":
                return
            snapshot = {}
            if sys.platform.startswith("linux"):
                try:
                    with os.scandir("/proc") as entries:
                        for entry in entries:
                            if entry.name.isdigit():
                                observed = _fleet_process_identity(int(entry.name))
                                if observed is not None:
                                    snapshot[int(entry.name)] = observed
                except OSError:
                    pass
            for group, owner in owners:
                # An IPC-recorded matching leader/child anchors this particular
                # session generation. A reused PID/PGID alone is insufficient.
                anchored = any((snapshot.get(pid) if snapshot else _fleet_process_identity(pid))
                               == (start, group, group)
                               for pid, start in list(owner["members"].items()))
                if not anchored:
                    continue
                with self._lock:
                    owner["members"].update({pid: observed[0] for pid, observed in snapshot.items()
                                              if observed[1:] == (group, group)})
                if signum is not None:
                    try:
                        os.killpg(group, signum)
                    except ProcessLookupError:
                        pass

        def reap_owned():
            # Subreaping changes adoption only; waitpid is restricted to the
            # exact child/start identities registered by our workers.
            for group, owner in owners_snapshot():
                for pid, start in list(owner["members"].items()):
                    if pid == group or _fleet_process_identity(pid) != (start, group, group):
                        continue
                    try:
                        os.waitpid(pid, os.WNOHANG)
                    except ChildProcessError:
                        pass

        def join_until(seconds):
            until = time.monotonic() + seconds
            while True:
                self._drain_registry()
                reap_owned()
                alive = [process for process in processes if process.is_alive()]
                remaining = until - time.monotonic()
                if remaining <= 0:
                    break
                # Keep draining synchronous child-start messages while waiting.
                if not alive:
                    time.sleep(min(.01, remaining))
                else:
                    alive[0].join(min(.025, remaining))
                if not alive and not any(_fleet_process_identity(pid) == (start, group, group)
                        for group, owner in owners_snapshot() for pid, start in list(owner["members"].items())):
                    break

        signal_owned(None)
        join_until(.2)
        signal_owned(signal.SIGTERM)
        for process in processes:
            if process.is_alive() and _fleet_process_identity(process.pid) is None:
                process.terminate()
        join_until(.6)
        if os.name == "posix":
            signal_owned(signal.SIGKILL)
        for process in processes:
            if process.is_alive():
                process.kill()
        join_until(.4)
        reap_owned()
        until = time.monotonic() + .2
        for manager in managers:
            if manager is not None:
                manager.join(max(0.0, until - time.monotonic()))

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            futures = list(self._futures)
            pools = [self._summary_pool, self._detail_pool, *self._retired]
        for future in futures:
            future.cancel()
        try:
            self._shutdown_pools(pools)
        finally:
            with self._registry_lock:
                self._registry.close()
            if self._subreaper_acquired:
                _fleet_subreaper(False)


class FairWorkGate:
    """FIFO permits with direct handoff; only the next waiter is awakened."""
    def __init__(self, permits=1):
        self.available = permits
        self.waiters = []
        self.lock = threading.Lock()

    def acquire(self, timeout=None):
        ready = threading.Event()
        with self.lock:
            if self.available and not self.waiters:
                self.available -= 1
                return True
            self.waiters.append(ready)
        try:
            if ready.wait(timeout):
                return True
        except BaseException:
            with self.lock:
                assigned = ready not in self.waiters
                if not assigned:
                    self.waiters.remove(ready)
            if assigned:
                self.release()
            raise
        with self.lock:
            if ready in self.waiters:
                self.waiters.remove(ready)
                return False
            # A release assigned this permit at the timeout boundary.
            return True

    def release(self):
        with self.lock:
            if self.waiters:
                self.waiters.pop(0).set()
            else:
                self.available += 1

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()


FLEET_READ_BUDGET_CEILING = 120.0


class FleetSummaryCache:
    """Reuse only complete reads whose local inputs can be checked again.

    This is deliberately narrower than the set of repositories Git supports.
    Unusual layouts and dependencies take the existing full-read path instead.
    Fingerprints describe metadata, never file contents or credentials.
    """

    # Local Linux filesystems with high-resolution change timestamps. Network,
    # FUSE, unknown and cross-device trees are not evidence of unchanged data.
    _LOCAL_FS = {0xEF53, 0x58465342, 0x9123683E, 0x01021994}

    def __init__(self, root: str):
        self.root = root
        self.entries = {}
        self.prepared = {}
        self.config_probes = {}
        self.output_probes = {}
        self.walk_slots = FairWorkGate(2)
        self.full_reads = FairWorkGate(8)
        self.full_read_budget = 10.0
        # Per-repository budget after a read ran out of time: a slow but complete
        # read is kept, instead of being cut at the base budget and repeated every cycle.
        self.repo_budgets = {}
        self.summary_runner = None
        self.ineligible_until = {}
        self.probe_details = {}
        self.launch_environment = self._environment_token()
        self.lock = threading.Lock()
        self.git = shutil.which("git")
        self.git_initial = self._external_file(self.git) if self.git else None
        self.attribute_paths = self._probe_attribute_paths(root)
        # A replaced git binary (a package upgrade) used to disable the cache until a restart.
        # It is now adopted once it has settled; see _rebaseline_git.
        self.git_rebaselines = 0
        self._rebaseline_lock = threading.Lock()

    # dpkg replaces /usr/bin/git by rename and keeps the archive mtime, so the inode change
    # time marks the install. Wait this long after it before adopting the new binary.
    GIT_SETTLE_SECONDS = 120.0

    @staticmethod
    def _probe_attribute_paths(root):
        paths = []
        for variable in ("GIT_ATTR_SYSTEM", "GIT_ATTR_GLOBAL"):
            value, rc, err = GitRepo(root)._run("var", variable, timeout=2)
            if rc or err or not value.strip():
                return None
            paths.append(value.rstrip("\n"))
        return paths

    def _rebaseline_git(self, git):
        """Adopt a replaced git binary once it has settled. True when adopted.

        Every cached summary and probe memo came from the previous binary, so all
        are dropped: each repository is read in full again before it is cached.
        Fingerprints also hash the git token, so an old entry can never match.
        """
        if git is None or not isinstance(git[1], tuple):
            return False
        changed_ns = max(git[1][7], git[1][8])
        if time.time_ns() - changed_ns < self.GIT_SETTLE_SECONDS * 1e9:
            return False
        with self._rebaseline_lock:
            if self._external_file(self.git) != git:
                return False
            if git == self.git_initial:
                return self.attribute_paths is not None
            attribute_paths = self._probe_attribute_paths(self.root)
            with self.lock:
                self.entries.clear()
            self.config_probes.clear()
            self.output_probes.clear()
            self.attribute_paths = attribute_paths
            self.git_initial = git
            self.git_rebaselines += 1
            return attribute_paths is not None

    @staticmethod
    def _environment_token():
        return tuple(sorted((k, v) for k, v in os.environ.items()
                            if k.startswith("GIT_") or k in ("PATH", "HOME", "XDG_CONFIG_HOME", "GITREAL_STASH_INSPECT_LIMIT")))

    def _oversized(self, path):
        # Negative optimization evidence only: full Git observations still run.
        self.ineligible_until[path] = time.monotonic() + 60
        self.probe_details[path]["outcome"] = "oversized"
        return None

    @staticmethod
    def _local_fs(path):
        if not sys.platform.startswith("linux"):
            return False
        try:
            import ctypes
            buf = (ctypes.c_long * 32)()
            # Reuse the ABI handle, never a filesystem result: every path is
            # still checked freshly, including after a mount/layout change.
            if getattr(FleetSummaryCache, '_libc', None) is None:
                FleetSummaryCache._libc = ctypes.CDLL(None, use_errno=True)
            if FleetSummaryCache._libc.statfs(os.fsencode(path), ctypes.byref(buf)) != 0:
                return False
            return buf[0] & 0xFFFFFFFF in FleetSummaryCache._LOCAL_FS
        except (OSError, AttributeError, TypeError):
            return False

    @staticmethod
    def _stat_tuple(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns,
                info.st_ctime_ns)

    def _external_file(self, path):
        if not path:
            return None
        try:
            link = os.lstat(path)
            if stat.S_ISLNK(link.st_mode):
                # Indirect external inputs can themselves have moving parents.
                return None
            if path == os.devnull:
                return (path, "null")
            if not stat.S_ISREG(link.st_mode) or not self._local_fs(path) or not os.access(path, os.R_OK):
                return None
            return (path, self._stat_tuple(link))
        except FileNotFoundError:
            # A missing file under a network mount is not reliably absent.
            parent = os.path.dirname(path) or "."
            try:
                while True:
                    try:
                        info = os.stat(parent)
                        break
                    except FileNotFoundError:
                        higher = os.path.dirname(parent) or "."
                        if higher == parent:
                            return None
                        parent = higher
                if not stat.S_ISDIR(info.st_mode) or not os.access(parent, os.X_OK) or not self._local_fs(parent):
                    return None
                return (path, "absent")
            except OSError:
                return None
        except OSError:
            return None

    def _external_inputs(self):
        if (self.attribute_paths is None or self.git_initial is None
                or self._environment_token() != self.launch_environment):
            return None
        git = self._external_file(self.git)
        if git != self.git_initial and not self._rebaseline_git(git):
            # Attribute paths and Git behavior may also have changed. Until the
            # new binary has settled and been adopted, every read is a full read.
            return None
        xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
        paths = [__file__, os.path.join(xdg, "git", "ignore"),
                 os.path.expanduser("~/.ssh/config"), *self.attribute_paths]
        result = [git]
        for path in paths:
            token = self._external_file(path)
            if token is None:
                return None
            result.append(token)
        return result

    def _ignored_output(self, path):
        """Exclude our own output only when Git excludes the entire directory."""
        if (os.path.abspath(path) != self.root
                or os.path.lexists(os.path.join(path, ".git", "refs", "stash"))
                or os.path.lexists(os.path.join(path, ".git", "packed-refs"))):
            return False
        repo = GitRepo(path)
        _, rc, err = repo._run("check-ignore", "-q", "--", OUTPUT_DIRNAME + "/", timeout=2)
        if rc or err:
            return False
        tracked, rc, err = repo._run("ls-files", "--cached", "-z", "--", OUTPUT_DIRNAME, timeout=2)
        return rc == 0 and not err and not tracked

    def _fingerprint(self, path):
        """Return a conservative tree/config fingerprint or None on uncertainty."""
        details = {"outcome": "unsupported_input", "wait_seconds": 0.0, "service_seconds": 0.0}
        self.probe_details[path] = details
        try:
            if time.monotonic() < self.ineligible_until.get(path, 0):
                details["outcome"] = "oversized_cooldown"
                return None
            if any(os.environ.get(k) for k in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE",
                    "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                    "GIT_NAMESPACE", "GIT_REPLACE_REF_BASE", "GIT_GRAFT_FILE")):
                return None
            gitdir = os.path.join(path, ".git")
            if not stat.S_ISDIR(os.lstat(gitdir).st_mode) or not self._local_fs(path):
                return None
            for name in ("commondir", "worktrees", "objects/info/alternates", "objects/info/http-alternates"):
                if os.path.lexists(os.path.join(gitdir, name)):
                    return None
            if os.path.lexists(os.path.join(path, ".gitmodules")):
                return None
            external = self._external_inputs()
            if external is None:
                return None
            config_paths = [os.path.join(gitdir, "config"),
                            os.environ.get("GIT_CONFIG_SYSTEM", "/etc/gitconfig"),
                            os.environ.get("GIT_CONFIG_GLOBAL", os.path.expanduser("~/.gitconfig")),
                            os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "git/config")]
            tokens = [self._external_file(p) for p in config_paths]
            if any(t is None for t in tokens):
                return None
            env_token = self._environment_token()
            config_key = (repr(tokens), env_token)
            memo = self.config_probes.get(path)
            if memo and memo[0] == config_key:
                cfg, rc, err = memo[1]
            else:
                cfg, rc, err = GitRepo(path)._run("config", "--null", "--list", "--show-origin", timeout=2)
                if rc == 0 and not err:
                    self.config_probes[path] = (config_key, (cfg, rc, err))
                else:
                    self.config_probes.pop(path, None)
            if rc or err or (cfg and not cfg.endswith("\0")):
                return None
            records = cfg.split("\0")
            if len(records) % 2 != 1:
                return None
            covered = {os.path.abspath(p) for p in config_paths}
            for origin in records[0:-1:2]:
                if origin.startswith("file:"):
                    if os.path.abspath(os.path.join(path, os.path.expanduser(origin[5:]))) not in covered:
                        return None
                elif origin != "command line:":
                    return None
            has_filters = False
            has_worktree = False
            for record in records[1::2]:
                key, sep, _ = record.partition("\n")
                key = key.lower()
                if not sep or key == "include.path" or key.startswith("includeif.") or key in {"core.excludesfile", "core.attributesfile", "core.hookspath",
                                      "extensions.worktreeconfig"}:
                    return None
                if key.startswith("submodule."):
                    return None
                has_filters = has_filters or key.startswith("filter.")
                has_worktree = has_worktree or key == "core.worktree"
            if has_filters and any(item[1] != "absent" and item[1] != "null"
                                   for item in external[-len(self.attribute_paths):]):
                return None
            digest = hashlib.sha256()
            digest.update(repr(external).encode("utf-8", "surrogateescape"))
            digest.update(cfg.encode("utf-8", "surrogateescape"))
            digest.update(repr(env_token).encode("utf-8", "surrogateescape"))
            if has_worktree:
                return None
            device = os.lstat(path).st_dev
            output_key = (config_key, repr(external), repr([self._external_file(p) for p in
                          (os.path.join(path, ".gitignore"), os.path.join(gitdir, "info/exclude"),
                           os.path.join(gitdir, "index"), os.path.join(gitdir, "refs", "stash"),
                           os.path.join(gitdir, "packed-refs"))]))
            output_memo = self.output_probes.get(path)
            if output_memo and output_memo[0] == output_key:
                ignored_output = output_memo[1]
            else:
                ignored_output = self._ignored_output(path)
                self.output_probes[path] = (output_key, ignored_output)
            # Bound Python/syscall contention only during the local stat walk.
            # Git configuration/ignore reads stay outside this resource.
            stack = [(path, "", False)]
            visited, discovered = 0, 1
            while stack:
                # Yield between bounded batches: a large peer cannot monopolize
                # the Python/syscall resource. Unbounded inventories reread Git.
                wait_started = time.monotonic()
                admitted = self.walk_slots.acquire(timeout=2)
                details["wait_seconds"] += time.monotonic() - wait_started
                if not admitted:
                    details["outcome"] = "metadata_contention"
                    return None
                service_started = time.monotonic()
                try:
                    for _ in range(256):
                        if not stack:
                            break
                        visited += 1
                        if visited > 8192:
                            return self._oversized(path)
                        current, relative, in_git = stack.pop()
                        info = os.lstat(current)
                        if info.st_dev != device:
                            return None
                        digest.update(os.fsencode(relative) + b"\0")
                        if ignored_output and relative == OUTPUT_DIRNAME:
                            if not stat.S_ISDIR(info.st_mode):
                                return None
                            # Contents cannot influence Git while the whole directory is
                            # ignored and no path within it is tracked. Git can still
                            # distinguish an empty directory from a nonempty one.
                            with os.scandir(current) as entries:
                                nonempty = next(entries, None) is not None
                            digest.update(repr((info.st_dev, info.st_ino, info.st_mode,
                                                info.st_uid, info.st_gid, nonempty)).encode("ascii") + b"\0")
                            continue
                        digest.update(struct.pack(">QQQQQQQqq", *self._stat_tuple(info)))
                        if stat.S_ISLNK(info.st_mode):
                            if in_git or os.path.basename(current) in (".gitattributes", ".gitignore"):
                                return None
                            digest.update(os.fsencode(os.readlink(current)) + b"\0")
                        elif stat.S_ISDIR(info.st_mode):
                            names = []
                            with os.scandir(current) as entries:
                                for entry in entries:
                                    discovered += 1
                                    if discovered > 8192:
                                        return self._oversized(path)
                                    names.append(entry.name)
                            for name in sorted(names, reverse=True):
                                child = os.path.join(current, name)
                                rel = os.path.join(relative, name)
                                if has_filters and (name == ".gitattributes" or rel == ".git/info/attributes"):
                                    return None
                                stack.append((child, rel, in_git or name == ".git"))
                        elif not stat.S_ISREG(info.st_mode):
                            return None
                finally:
                    details["service_seconds"] += time.monotonic() - service_started
                    self.walk_slots.release()
            details["outcome"] = "complete"
            return digest.digest()
        except (OSError, ValueError, UnicodeError, struct.error):
            return None

    @staticmethod
    def _index_supported(path):
        raw, rc, err = GitRepo(path)._run("ls-files", "--stage", "-z", timeout=2)
        if rc or err or (raw and not raw.endswith("\0")):
            return False
        for record in raw.split("\0"):
            if not record:
                continue
            meta, sep, filename = record.partition("\t")
            fields = meta.split()
            if not sep or len(fields) != 3 or fields[0] == "160000":
                return False
            # Attributes staged in the index can be used even if absent on disk.
            if os.path.basename(filename) == ".gitattributes":
                return False
        return True

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    def prepare(self, paths, config):
        # Compatibility entry point; probes belong to independent repository work.
        self.prepared = {}

    def read(self, path, config):
        check_clock = time.monotonic()
        prepared = self.prepared.get(path)
        if prepared is None:
            observed = self._now()
            config_token = hashlib.sha256(repr(config).encode("utf-8", "surrogateescape")).digest()
            before = self._fingerprint(path)
        else:
            observed, config_token, before = prepared
        before_details = dict(self.probe_details.get(path) or {})
        with self.lock:
            entry = self.entries.get(path)
        if before is not None and entry and (before, config_token) == entry[0] and time.monotonic() < entry[2]:
            row = dict(entry[1])
            row["last_checked_at"] = observed
            row["check_started_at"] = observed
            row["check_completed_at"] = self._now()
            row["check_duration_seconds"] = time.monotonic() - check_clock
            row["observation_basis"] = "unchanged_metadata"
            row.update(cache_probe_outcome=before_details.get("outcome"), cache_reuse="validated_hit",
                       metadata_wait_seconds=before_details.get("wait_seconds"),
                       metadata_service_seconds=before_details.get("service_seconds"))
            return row
        probe_duration = time.monotonic() - check_clock
        queued_at = time.monotonic()
        with self.lock:
            budget = max(self.full_read_budget, self.repo_budgets.get(path, 0.0))
        with self.full_reads:
            worker_pid = None
            if self.summary_runner is not None:
                packet = self.summary_runner(path, dict(config), budget)
                row = packet['row']
                read_started_at = packet['read_started_at']
                read_completed_at = packet['read_completed_at']
                worker_pid = packet['worker_pid']
                started = packet['started_monotonic']
                queue_duration = max(0.0, started - queued_at) if started is not None else None
                read_duration = packet['read_duration_seconds']
            else:
                read_started_at = self._now()
                read_clock = time.monotonic()
                queue_duration = read_clock - queued_at
                previous_deadline = getattr(_FLEET_READ_LOCAL, "deadline", None)
                _FLEET_READ_LOCAL.deadline = read_clock + budget
                try:
                    row = repo_summary(path, config)
                    read_completed_at = self._now()
                finally:
                    if previous_deadline is None:
                        del _FLEET_READ_LOCAL.deadline
                    else:
                        _FLEET_READ_LOCAL.deadline = previous_deadline
                read_duration = time.monotonic() - read_clock
                if read_duration > budget:
                    row = _invalidate_fleet_row(row, "Fleet full-read work budget exceeded; retrying")
        exceeded = ((read_duration is not None and read_duration > budget)
                    or "work budget exceeded" in str(row.get("error") or ""))
        with self.lock:
            if exceeded:
                # Double the next attempt's budget (bounded), so the repository gets one complete reading.
                self.repo_budgets[path] = min(FLEET_READ_BUDGET_CEILING, max(budget, read_duration or 0.0) * 2)
            elif row.get("read_complete") is True and read_duration is not None and path in self.repo_budgets:
                # Keep 3x headroom over the last complete read; drop the override once the base budget covers it.
                keep = read_duration * 3
                if keep <= self.full_read_budget:
                    self.repo_budgets.pop(path, None)
                else:
                    self.repo_budgets[path] = min(FLEET_READ_BUDGET_CEILING, keep)
        row["read_budget_seconds"] = budget
        row["last_read_at"] = read_started_at
        row["last_checked_at"] = observed if before is not None else read_started_at
        after = self._fingerprint(path) if before is not None else None
        row.update(check_started_at=observed, check_completed_at=self._now(),
                   check_duration_seconds=time.monotonic() - check_clock,
                   probe_duration_seconds=probe_duration, read_duration_seconds=read_duration,
                   read_queue_duration_seconds=queue_duration, read_worker_pid=worker_pid,
                   read_started_at=read_started_at, read_completed_at=read_completed_at,
                   observation_basis="full_read")
        after_details = dict(self.probe_details.get(path) or {})
        row.update(cache_probe_outcome=before_details.get("outcome"), cache_reuse="full_read",
                   metadata_wait_seconds=before_details.get("wait_seconds"),
                   metadata_service_seconds=before_details.get("service_seconds"))
        changed_config = config_token != hashlib.sha256(repr(config).encode("utf-8", "surrogateescape")).digest()
        if (before is not None and before != after) or changed_config:
            row = _invalidate_fleet_row(row, "Repository inputs changed during inspection; retrying")
        if row.get("read_complete") is not True or row.get("error"):
            row = _invalidate_fleet_row(row, row.get("error") or "Repository inventory incomplete")
        can_cache = (before is not None and before == after and row.get("read_complete") is True
                     and not row.get("error") and row.get("hooks", {}).get("read_complete") is True
                     and self._index_supported(path))
        with self.lock:
            if can_cache:
                self.entries[path] = ((after, config_token), dict(row), time.monotonic() + 3600)
            elif (before_details.get("outcome") != "metadata_contention"
                  and after_details.get("outcome") != "metadata_contention"):
                self.entries.pop(path, None)
            # A deferred proof never refreshes cached evidence. Retained entries
            # require a later complete matching fingerprint/config and live TTL.
        return row

    def retain(self, paths):
        selected = set(paths)
        with self.lock:
            self.entries = {p: value for p, value in self.entries.items() if p in selected}



def fleet_substantive_digest(state: dict) -> str:
    return FleetApp.substantive_digest(state)


class FleetApp:
    @staticmethod
    def substantive_digest(state: dict) -> str:
        """Deterministic SHA-256 over substantive fleet state, ignoring volatile clocks, PIDs, publication_id, and relative-time text."""
        import hashlib as _hashlib
        volatile_row = {
            "generated_at", "last_checked_at", "last_read_at", "observation_basis",
            "check_started_at", "check_completed_at", "check_duration_seconds",
            "probe_duration_seconds", "read_duration_seconds", "read_queue_duration_seconds",
            "read_started_at", "read_completed_at", "read_worker_pid",
            "metadata_wait_seconds", "metadata_service_seconds",
            "cache_hit", "cache_reuse", "cache_probe_outcome", "read_ms", "duration_ms",
        }
        norm_repos = []
        for row in state.get("repos") or []:
            if not isinstance(row, dict):
                continue
            cleaned = {k: v for k, v in row.items() if k not in volatile_row}
            if isinstance(cleaned.get("last_commit"), dict):
                lc = dict(cleaned["last_commit"])
                lc.pop("when", None)
                cleaned["last_commit"] = lc
            if isinstance(cleaned.get("actions"), dict):
                acts = {}
                for ak, av in cleaned["actions"].items():
                    if isinstance(av, dict):
                        ac = dict(av)
                        ac.pop("publication_id", None)
                        acts[ak] = ac
                    else:
                        acts[ak] = av
                cleaned["actions"] = acts
            norm_repos.append(cleaned)
        norm_repos.sort(key=lambda r: str(r.get("path") or r.get("name") or ""))
        totals = dict(state.get("totals") or {})
        totals.pop("cache_probe_outcomes", None)
        payload = {
            "root": state.get("root"),
            "read_complete": state.get("read_complete"),
            "read_errors": state.get("read_errors"),
            "registry_authority": state.get("registry_authority"),
            "drift_unregistered": state.get("drift_unregistered"),
            "drift_missing": state.get("drift_missing"),
            "totals": totals,
            "repos": norm_repos,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        return _hashlib.sha256(encoded).hexdigest()


    def __init__(self, root: str, port: int, interval: float, pinned=None, registry_paths=None,
                 registry_file=None, publish_on_change: bool = False,
                 publish_heartbeat: float = 300.0, publish_min_interval: float = 10.0,
                 outdir: str | None = None):
        self.root = os.path.abspath(root)
        self.port, self.interval = port, interval
        self.pinned = list(pinned or [])
        self.registry_authority = registry_paths is not None
        self.registry_paths = list(registry_paths or [])
        # The reader runs for days. Re-reading its registry file each scan lets a
        # retired or moved repository stop counting as missing without a restart.
        self.registry_file = registry_file if self.registry_authority else None
        self.registry_reload_error = None
        self.outdir = os.path.abspath(outdir) if outdir else os.path.join(self.root, OUTPUT_DIRNAME)
        self.event_engine = None
        if os.path.islink(self.outdir):
            raise OSError("Refusing a symlinked GIT_REAL output directory")
        os.makedirs(self.outdir, exist_ok=True)
        gi = os.path.join(self.outdir, ".gitignore")
        if not os.path.lexists(gi):
            try:
                with open(gi, "x", encoding="utf-8") as fh:
                    fh.write("*\n")
            except FileExistsError:
                pass
        self.config = {}
        self.state, self.lock = {}, threading.Lock()
        self.scan_lock = threading.Lock()
        self.drift = {}
        self.rows = {}
        self.rows_dirty = False
        self.inventory_error = None
        self.active = {}
        self.full_reads = FairWorkGate(8)
        self.process_reader = None
        self.config_version = repr(self.config)
        self.publish_on_change = bool(publish_on_change)
        self.publish_heartbeat = max(0.05, float(publish_heartbeat))
        self.publish_min_interval = max(0.0, float(publish_min_interval))
        self._content_revision = 0
        self._last_substantive_digest = None
        self._last_disk_publish_mono = 0.0
        self._last_heartbeat_at = None
        self._last_publish_reason = "initial"
        self._pending_substantive_write = False
        self.publish_stats = {
            "mode": "publish_on_change" if self.publish_on_change else "every_scan",
            "heartbeat_seconds": self.publish_heartbeat,
            "min_interval_seconds": self.publish_min_interval,
            "disk_writes": 0,
            "substantive_writes": 0,
            "heartbeat_writes": 0,
            "skipped_unchanged": 0,
        }
        self.repo_paths = self._discover()

    def _reload_registry(self) -> None:
        if not self.registry_file:
            return
        try:
            self.registry_paths = load_registry_repo_paths(self.registry_file)
            self.registry_reload_error = None
        except (OSError, ValueError) as exc:
            # Keep the last list that loaded; report each distinct failure once.
            if str(exc) != self.registry_reload_error:
                self.registry_reload_error = str(exc)
                print(f"[gitreal] registry reload failed; keeping the last loaded list: {exc}",
                      file=sys.stderr)

    def _discover(self) -> list[str]:
        if self.registry_authority:
            self._reload_registry()
            try:
                self.drift = registry_fleet_paths(self.root, self.registry_paths)
            except OSError as exc:
                # Drift discovery is advisory; it cannot prevent independent
                # observations of the authoritative registered selection.
                self.drift = registry_fleet_paths(self.root, self.registry_paths, discover_drift=False)
                self.drift['discovery_errors'] = [str(exc)]
            return list(self.drift.get("present") or [])
        return discover_repos(self.root, pinned=self.pinned)

    def _assemble(self, paths):
        rows = [self.rows.get(p) or {"path": p, "name": os.path.basename(p),
                "read_complete": False, "error": "Initial inspection pending"} for p in paths]
        state = build_fleet_state(self.root, paths, self.config,
                                  registry_paths=self.registry_paths, precomputed=rows)
        if self.registry_authority:
            state.update(registry_authority=True,
                         drift_unregistered=list(self.drift.get("drift_unregistered") or []),
                         drift_missing=list(self.drift.get("drift_missing") or []))
            for key in ("drift_unregistered", "drift_missing"):
                state["totals"][key] = len(state[key])
            discovery_errors = list(self.drift.get('discovery_errors') or [])
            state['drift_discovery_complete'] = not discovery_errors
            state['drift_discovery_errors'] = discovery_errors
            if discovery_errors:
                state['read_complete'] = False
                state['read_errors'].append(drift_discovery_note(discovery_errors))
            if state["drift_missing"] or self.registry_reload_error:
                state["read_complete"] = False
                state["read_errors"].append(self.registry_reload_error or "Registered repositories are missing")
        if getattr(self, "summary_cache", None) is not None:
            for source, target in (("last_read_at", "oldest_full_read_at"),
                                   ("last_checked_at", "oldest_check_at")):
                stamps = [r.get(source) for r in rows]
                state[target] = min(stamps) if stamps and all(stamps) else None
        if self.inventory_error:
            state['read_complete'] = False
            state['read_errors'].append(self.inventory_error)
        has_any_read = bool(self.rows) or not paths
        if has_any_read:
            digest_now = self.substantive_digest(state)
            if self._last_substantive_digest is None:
                self._content_revision = 1
                self._last_substantive_digest = digest_now
                self._pending_substantive_write = True
            elif digest_now != self._last_substantive_digest:
                self._content_revision += 1
                self._last_substantive_digest = digest_now
                self._pending_substantive_write = True
        state["content_revision"] = self._content_revision
        state["heartbeat_at"] = self._last_heartbeat_at or state.get("generated_at")
        state["publish_reason"] = self._last_publish_reason
        state["publish_stats"] = dict(self.publish_stats)
        self.state = state
        self.rows_dirty = False
        return state

    def _read_publish(self, path, config):
        try:
            cache = getattr(self, "summary_cache", None)
            if cache:
                row = cache.read(path, config)
            else:
                with self.full_reads:
                    row = repo_summary(path, config)
        except Exception as exc:
            row = {"path": path, "name": os.path.basename(path), "read_complete": False,
                   "error": str(exc), "last_checked_at": datetime.now(timezone.utc).isoformat()}
        if row.get("read_complete") is not True or row.get("error"):
            row = _invalidate_fleet_row(row, row.get("error") or "Repository inventory incomplete")
            row["observation_basis"] = "error"
        else:
            now_iso = datetime.now(timezone.utc).isoformat()
            row.setdefault("last_checked_at", now_iso)
            row.setdefault("last_read_at", row["last_checked_at"])
            if not row.get("observation_basis"):
                row["observation_basis"] = (
                    "cache_validated_unchanged"
                    if row.get("cache_hit") is True or (row.get("last_read_at") and row.get("last_checked_at") and row["last_read_at"] != row["last_checked_at"])
                    else "full_read"
                )
        with self.lock:
            if path in self.repo_paths and repr(config) == repr(self.config):
                self.rows[path] = row
                self.rows_dirty = True
        return row

    def rescan(self, wait=True):
        # Discovery owns its own lane; no repository input probe runs here.
        with self.scan_lock:
            try:
                paths = self._discover()
                cache = getattr(self, "summary_cache", None)
                if cache:
                    cache.full_read_budget = max(0.5, min(10.0, self.interval / 3))
                    cache.retain(paths)
                with self.lock:
                    self.repo_paths = paths
                    if repr(self.config) != self.config_version:
                        self.rows = {p: _invalidate_fleet_row(r, "Observation configuration changed; inspection pending")
                                     for p, r in self.rows.items()}
                        self.config_version = repr(self.config)
                    self.inventory_error = None
                    self.rows = {p: r for p, r in self.rows.items() if p in paths}
                    self._assemble(paths)
                if wait:
                    build_fleet_state(self.root, paths, self.config,
                                      summary_reader=self._read_publish)
                else:
                    for path in paths:
                        previous = self.active.get(path)
                        if previous is None or not previous.is_alive():
                            worker = threading.Thread(target=self._read_publish,
                                                      args=(path, dict(self.config)), daemon=True)
                            self.active[path] = worker
                            worker.start()
                with self.lock:
                    state = self._assemble(paths)
            except Exception as exc:  # noqa: BLE001
                state = _fleet_failure_state(self.root, f"Fleet refresh failed: {exc}")
                state["registry_authority"] = self.registry_authority
                with self.lock:
                    self.inventory_error = state["read_errors"][0]
                    self.state = state
            now_mono = time.monotonic() if hasattr(time, "monotonic") else (time.time() if hasattr(time, "time") else 0.0)
            should_write = True
            reason = "poll"
            if self.publish_on_change:
                elapsed = now_mono - self._last_disk_publish_mono if self._last_disk_publish_mono > 0 else float("inf")
                if self._last_disk_publish_mono == 0.0:
                    should_write = True
                    reason = "initial"
                elif self._pending_substantive_write and elapsed >= self.publish_min_interval:
                    should_write = True
                    reason = "substantive_change"
                elif elapsed >= self.publish_heartbeat:
                    should_write = True
                    reason = "heartbeat"
                else:
                    should_write = False
                    self.publish_stats["skipped_unchanged"] += 1
            if should_write:
                hb_iso = datetime.now(timezone.utc).isoformat()
                with self.lock:
                    self._last_heartbeat_at = hb_iso
                    self._last_publish_reason = reason
                    self._last_disk_publish_mono = now_mono
                    if reason in ("initial", "substantive_change"):
                        self._pending_substantive_write = False
                        self.publish_stats["substantive_writes"] += 1
                    elif reason == "heartbeat":
                        self.publish_stats["heartbeat_writes"] += 1
                    self.publish_stats["disk_writes"] += 1
                    state = dict(state)
                    state["content_revision"] = self._content_revision
                    state["heartbeat_at"] = hb_iso
                    state["publish_reason"] = reason
                    state["publish_stats"] = dict(self.publish_stats)
                    self.state = state
                try:
                    atomic_write_text(os.path.join(self.outdir, "git-real-fleet.json"),
                                      json.dumps(state, indent=2) + "\n")
                    if not self.config.get("quick"):
                        atomic_write_text(os.path.join(self.outdir, "git-real-fleet.html"),
                                          render_fleet_html(state, self.port, self.interval))
                except OSError as exc:
                    with self.lock:
                        self.state = dict(self.state, read_complete=False,
                                          read_errors=[f"Fleet snapshot publication failed: {exc}"])
            else:
                with self.lock:
                    self.state = dict(self.state, publish_stats=dict(self.publish_stats))
            return self.state

    def get_state(self):
        with self.lock:
            state = self._assemble(self.repo_paths) if self.rows_dirty else self.state
        ev_eng = getattr(self, "event_engine", None)
        if ev_eng is not None and state:
            state = ev_eng.stamp_state(state)
        if "oldest_check_at" not in state:
            return state
        # These ages are calculated on every request, including during a long scan.
        state = dict(state)
        state["generated_at"] = datetime.now(timezone.utc).isoformat()
        state["content_revision"] = self._content_revision
        state["heartbeat_at"] = self._last_heartbeat_at or state["generated_at"]
        state["publish_stats"] = dict(self.publish_stats)
        # A row unchecked for longer than this becomes unknown; pages hold a repository's
        # separate live read to the same limit.
        state["check_interval_seconds"] = self.interval
        now = datetime.now(timezone.utc)
        for source, target in (("oldest_full_read_at", "full_read_age_seconds"),
                               ("oldest_check_at", "check_age_seconds")):
            try:
                age = (now - datetime.fromisoformat(state[source])).total_seconds()
                state[target] = max(0, age) if age >= -1 else None
            except (TypeError, ValueError):
                state[target] = None
        overdue = []
        for original in state.get("repos", []):
            row = original
            try:
                age = (now - datetime.fromisoformat(original["last_checked_at"])).total_seconds()
                if age < -1:
                    age = float("inf")
            except (KeyError, TypeError, ValueError):
                age = float("inf")
            if age > self.interval:
                row = _invalidate_fleet_row(original, "Repository check is overdue; current state is unknown")
                overdue.append(row)
            else:
                overdue.append(row)
        if any(r is not old for r, old in zip(overdue, state.get("repos", []))):
            state["repos"] = overdue
            state["read_complete"] = False
            state["observation_overdue"] = True
            state["read_errors"] = list(state.get("read_errors") or []) + [
                "One or more repository checks are overdue; current state is unknown"]
            totals = dict(state.get("totals") or {})
            totals.update(
                unknown_repos=sum(r.get("read_complete") is not True for r in overdue),
                unknown_unpushed_repos=sum(r.get("unpushed") is None for r in overdue),
                clean_repos=sum(_repo_is_verified_clean(r) for r in overdue),
                dirty_repos=sum(bool(r.get("dirty_files")) for r in overdue),
                total_dirty_files=sum(r.get("dirty_files") or 0 for r in overdue),
                total_side_branches=sum(r.get("side_branches") or 0 for r in overdue),
                total_unpushed=(sum(r["unpushed"] for r in overdue)
                                if all(r.get("unpushed") is not None for r in overdue) else None),
                known_unpushed=sum(r.get("unpushed") or 0 for r in overdue),
                unpushed_total_complete=all(r.get("unpushed") is not None for r in overdue),
                total_stashes=sum(r.get("stashes") or 0 for r in overdue),
                embedded_repos=sum(1 for r in overdue if r.get("read_complete") is True and r.get("embedded")),
                heavy_repos=sum(1 for r in overdue if r.get("read_complete") is True
                                and (r.get("push_weight") or {}).get("heavy")),
                external_repos=sum(1 for r in overdue if r.get("read_complete") is True and r.get("external")),
                repos_with_unmerged_stashes=sum(
                    1 for r in overdue if r.get("read_complete") is True
                    and (r.get("stash_summary") or {}).get("unmerged")),
                local_closeout_complete_repos=sum(
                    1 for r in overdue if (r.get("closeout") or {}).get("local_state_complete") is True),
                object_storage_unknown_repos=sum(
                    1 for r in overdue if r.get("read_complete") is not True
                    or (r.get("object_storage") or {}).get("complete") is not True),
                object_maintenance_repos=sum(
                    1 for r in overdue if r.get("read_complete") is True
                    and (r.get("object_storage") or {}).get("maintenance_required") is True),
            )
            state["totals"] = totals
        return state

    def repo_state(self, path: str):
        path = os.path.abspath(path)
        with self.lock:
            selected = {os.path.abspath(p) for p in self.repo_paths}
        if path not in selected:
            return {"error": "unknown repo"}
        reader = getattr(self, "process_reader", None)
        return reader.detail(path, dict(self.config)) if reader else build_state(GitRepo(path), self.config)




# ----------------------------------------------------------------------------
# Design C: event-driven fleet scheduler (--events, opt-in)
# ----------------------------------------------------------------------------
class FleetEventEngine:
    """Inotify-driven fleet scheduler reusing GIT_REAL's own read/build/render engine.

    Maintains WI-08's 3-clock contract:
      - per-row last_read_at (only advances on a real repo read)
      - per-row last_checked_at + observation_basis (watch-attested when healthy,
        frozen at first pending change when dirty, or error/unknown on watch error)
      - per-fleet content_revision + heartbeat_at
    """

    _IN_MODIFY = 0x2
    _IN_ATTRIB = 0x4
    _IN_CLOSE_WRITE = 0x8
    _IN_MOVED_FROM = 0x40
    _IN_MOVED_TO = 0x80
    _IN_CREATE = 0x100
    _IN_DELETE = 0x200
    _IN_DELETE_SELF = 0x400
    _IN_MOVE_SELF = 0x800
    _IN_Q_OVERFLOW = 0x4000
    _IN_IGNORED = 0x8000
    _IN_ISDIR = 0x40000000
    _IN_ONLYDIR = 0x01000000
    _IN_DONT_FOLLOW = 0x02000000
    _IN_EXCL_UNLINK = 0x04000000
    _MASK = (
        0x2 | 0x4 | 0x8 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800
        | 0x01000000 | 0x02000000 | 0x04000000
    )
    _HEAVY_IGN_DIRS = frozenset({
        "node_modules", ".venv", "venv", "__pycache__", ".git", ".cache",
        "target", "dist", "build", ".next", ".nuxt", ".pytest_cache",
        ".mypy_cache", ".ruff_cache", ".tox", "vendor",
    })
    _IGN_REASON = "Ignored paths have no proven durable copy"

    def __init__(
        self,
        app: "FleetApp",
        *,
        debounce: float = 1.5,
        max_latency: float = 10.0,
        reconcile_cycle: float = 720.0,
        rel_period: float = 30.0,
        publish_period: float = 10.0,
        inventory_period: float = 60.0,
        readers: int = 4,
        per_repo_watch_cap: int = 60000,
        total_watch_cap: int = 150000,
        ign_subdir_cap: int = 64,
    ):
        import ctypes
        self.app = app
        self.debounce = max(0.05, float(debounce))
        self.max_latency = max(self.debounce, float(max_latency))
        self.reconcile_cycle = max(0.5, float(reconcile_cycle))
        self.rel_period = max(1.0, float(rel_period))
        self.publish_period = max(0.2, float(publish_period))
        self.inventory_period = max(1.0, float(inventory_period))
        self.readers = max(1, int(readers))
        self.per_repo_watch_cap = int(per_repo_watch_cap)
        self.total_watch_cap = int(total_watch_cap)
        self.ign_subdir_cap = int(ign_subdir_cap)

        self._libc = ctypes.CDLL(None, use_errno=True)
        self._fd = self._libc.inotify_init1(0o4000 | 0o2000000)
        if self._fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"inotify_init1 failed: {os.strerror(err)}")

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

        self.wd_map: dict[int, tuple[str, str, str]] = {}  # wd -> (owner_repo_or_root, dirpath, kind)
        self.repo_watches: dict[str, set[int]] = {}
        self.repo_ign_subdirs: dict[str, int] = {}
        self.watch_errors: dict[str, int] = {}
        self.ignored_dirs_map: dict[str, set[str]] = {}
        self.ignore_memo: dict[str, dict[str, bool]] = {}
        self.ign_present: dict[str, bool | None] = {}
        self.linked_worktrees: dict[str, set[str]] = {}

        self.states: dict[str, dict] = {}
        self.probe_due: dict[str, float] = {}
        self.inflight: set[str] = set()
        self._inventory_dirty_at: float | None = None
        self._last_inventory_check: float = 0.0
        self._next_reconcile: float = float("inf")

        self.overflow_count: int = 0
        self.overflow_active: bool = False
        self.overflow_started_wall: float = 0.0
        self.stats = {
            "events_total": 0,
            "events_dropped_by_hook": 0,
            "overflows": 0,
            "reads_total": 0,
            "reads_by_reason": {},
            "probes_scheduled": 0,
            "probes_run": 0,
            "presence_flips": 0,
            "modify_only_filtered": 0,
            "rel_passes": 0,
            "rel_fields_updated": 0,
            "inventory_refreshes": 0,
            "linked_worktrees_watched": 0,
        }
        # Optional test hooks for deterministic adverse fault injection
        self.drop_event_predicate = None

    @staticmethod
    def _iso(ts: float | None) -> str | None:
        if ts is None:
            return None
        return datetime.fromtimestamp(ts, timezone.utc).isoformat()

    @classmethod
    def _row_has_ignored(cls, row: dict | None) -> bool | None:
        if not isinstance(row, dict):
            return None
        a = (row.get("actions") or {}).get("clean_ignored")
        if not isinstance(a, dict) or "scope" not in a:
            return None
        return any(cls._IGN_REASON in str(x) for x in (a.get("reasons") or []))

    def watch_healthy(self, repo: str) -> bool:
        if self.overflow_active:
            return False
        if self.watch_errors.get(repo, 0) > 0:
            return False
        return bool(self.repo_watches.get(repo))

    def _add_watch(self, owner: str, dirpath: str, kind: str) -> bool:
        if kind not in ("root", "registry"):
            if len(self.repo_watches.get(owner, ())) >= self.per_repo_watch_cap or len(self.wd_map) >= self.total_watch_cap:
                self.watch_errors[owner] = self.watch_errors.get(owner, 0) + 1
                return False
        if os.path.islink(dirpath):
            return False
        try:
            enc = os.fsencode(dirpath)
        except OSError:
            if kind not in ("root", "registry"):
                self.watch_errors[owner] = self.watch_errors.get(owner, 0) + 1
            return False
        ctypes.set_errno(0)
        wd = self._libc.inotify_add_watch(self._fd, enc, self._MASK)
        if wd < 0:
            err = ctypes.get_errno()
            if err in (errno.ENOENT, errno.ENOTDIR):
                return False
            if kind not in ("root", "registry"):
                self.watch_errors[owner] = self.watch_errors.get(owner, 0) + 1
            return False
        self.wd_map[wd] = (owner, dirpath, kind)
        if kind not in ("root", "registry"):
            self.repo_watches.setdefault(owner, set()).add(wd)
        return True

    def _remove_repo_watches(self, repo: str, kinds: tuple[str, ...] | None = None, mark_error: bool = False) -> int:
        removed = 0
        wds = list(self.repo_watches.get(repo, ()))
        for wd in wds:
            info = self.wd_map.get(wd)
            if info is None:
                self.repo_watches.get(repo, set()).discard(wd)
                continue
            if kinds is not None and info[2] not in kinds:
                continue
            self._libc.inotify_rm_watch(self._fd, wd)
            self.wd_map.pop(wd, None)
            self.repo_watches.get(repo, set()).discard(wd)
            removed += 1
        if kinds is None:
            self.repo_watches.pop(repo, None)
            self.repo_ign_subdirs.pop(repo, None)
            self.ignored_dirs_map.pop(repo, None)
            self.ignore_memo.pop(repo, None)
            self.linked_worktrees.pop(repo, None)
            if not mark_error:
                self.watch_errors.pop(repo, None)
        if mark_error:
            self.watch_errors[repo] = self.watch_errors.get(repo, 0) + 1
        return removed

    def drop_repo_watches(self, repo: str, kinds: tuple[str, ...] | None = None, mark_error: bool = False) -> int:
        """Test helper: detach watches for a repo (optionally only specific kinds such as ('ign',))."""
        with self._lock:
            return self._remove_repo_watches(os.path.abspath(repo), kinds=kinds, mark_error=mark_error)

    def inject_overflow(self) -> None:
        """Test helper / recovery path: handle IN_Q_OVERFLOW by forcing full re-read of every repo."""
        now_wall = time.time()
        now_mono = time.monotonic()
        with self._lock:
            self.overflow_count += 1
            self.stats["overflows"] += 1
            self.overflow_active = True
            self.overflow_started_wall = now_wall
            for p, st in self.states.items():
                st["dirty_since"] = st["dirty_since"] or now_mono
                st["last_event"] = now_mono - self.debounce
                st["why"] = "overflow"

    @staticmethod
    def _discover_ignored_dirs(repo: str) -> set[str]:
        try:
            r = subprocess.run(
                ["git", "--no-optional-locks", "-C", repo, "-c", "core.fsmonitor=false",
                 "ls-files", "-o", "-i", "--exclude-standard", "--directory", "-z"],
                capture_output=True, timeout=90,
            )
            if r.returncode != 0:
                return set()
            return {
                os.path.normpath(os.path.join(repo, os.fsdecode(e)))
                for e in r.stdout.split(b"\0") if e.endswith(b"/")
            }
        except Exception:
            return set()

    @staticmethod
    def _discover_linked_worktrees(repo: str) -> set[str]:
        out: set[str] = set()
        try:
            r = subprocess.run(
                ["git", "--no-optional-locks", "-C", repo, "worktree", "list", "--porcelain", "-z"],
                capture_output=True, timeout=15,
            )
            if r.returncode != 0:
                return out
            repo_real = os.path.realpath(repo)
            for token in r.stdout.split(b"\0"):
                if token.startswith(b"worktree "):
                    wt = os.fsdecode(token[9:])
                    if os.path.isdir(wt) and os.path.realpath(wt) != repo_real:
                        out.add(os.path.normpath(wt))
        except Exception:
            pass
        return out

    def _watch_ignored_tree(self, repo: str, start: str) -> None:
        self._add_watch(repo, start, "ign")
        base_name = os.path.basename(start)
        if base_name in self._HEAVY_IGN_DIRS:
            return
        for dirpath, dirnames, _ in os.walk(start):
            keep = []
            for dn in dirnames:
                if dn in self._HEAVY_IGN_DIRS:
                    continue
                if self.repo_ign_subdirs.get(repo, 0) >= self.ign_subdir_cap:
                    continue
                full = os.path.join(dirpath, dn)
                if os.path.islink(full) or os.path.lexists(os.path.join(full, ".git")):
                    continue
                if self._add_watch(repo, full, "ign"):
                    self.repo_ign_subdirs[repo] = self.repo_ign_subdirs.get(repo, 0) + 1
                    keep.append(dn)
            dirnames[:] = keep

    def _walk_worktree(self, repo: str, start: str, ign: set[str], is_linked: bool = False) -> None:
        kind = "wt_linked" if is_linked else "wt"
        for dirpath, dirnames, _ in os.walk(start):
            keep = []
            for dn in dirnames:
                full = os.path.normpath(os.path.join(dirpath, dn))
                if dn == ".git" or os.path.islink(full) or os.path.lexists(os.path.join(full, ".git")):
                    continue
                if not is_linked and full in ign:
                    self._watch_ignored_tree(repo, full)
                    continue
                keep.append(dn)
            dirnames[:] = keep
            if not self._add_watch(repo, dirpath, kind):
                dirnames[:] = []

    def _watch_repo(self, repo: str) -> None:
        ign = self._discover_ignored_dirs(repo)
        self.ignored_dirs_map[repo] = ign
        self.ignore_memo.pop(repo, None)
        gd = os.path.join(repo, ".git")
        if os.path.isdir(gd):
            self._add_watch(repo, gd, "git")
            for sub in ("refs", "logs", "worktrees", "objects"):
                base = os.path.join(gd, sub)
                if os.path.isdir(base) and not os.path.islink(base):
                    for dp, dirnames, _ in os.walk(base):
                        dirnames[:] = [dn for dn in dirnames if not os.path.islink(os.path.join(dp, dn))]
                        self._add_watch(repo, dp, "git")
            for sub in ("info", "hooks"):
                p = os.path.join(gd, sub)
                if os.path.isdir(p) and not os.path.islink(p):
                    self._add_watch(repo, p, "git")
        elif os.path.isfile(gd):
            # Linked or submodule .git pointer file: resolve gitdir
            try:
                txt = open(gd, "r", encoding="utf-8", errors="replace").read().strip()
                if txt.startswith("gitdir:"):
                    real_gd = os.path.normpath(os.path.join(repo, txt[7:].strip()))
                    if os.path.isdir(real_gd):
                        self._add_watch(repo, real_gd, "git")
            except OSError:
                pass
        self._walk_worktree(repo, repo, ign, is_linked=False)
        linked = self._discover_linked_worktrees(repo)
        self.linked_worktrees[repo] = linked
        for wt in linked:
            self._walk_worktree(repo, wt, set(), is_linked=True)
        self.stats["linked_worktrees_watched"] = sum(len(v) for v in self.linked_worktrees.values())

    def _sync_linked_worktrees(self, repo: str) -> None:
        cur = self._discover_linked_worktrees(repo)
        prev = self.linked_worktrees.get(repo, set())
        added = cur - prev
        for wt in added:
            self._walk_worktree(repo, wt, set(), is_linked=True)
        self.linked_worktrees[repo] = cur
        self.stats["linked_worktrees_watched"] = sum(len(v) for v in self.linked_worktrees.values())

    def _name_ignored(self, repo: str, d: str, name: str, isdir: bool = False) -> bool:
        try:
            rel = os.path.relpath(os.path.join(d, name), repo)
        except ValueError:
            return False
        if rel.startswith(".."):
            return False
        key = rel + ("/" if isdir else "")
        memo = self.ignore_memo.setdefault(repo, {})
        if key in memo:
            return memo[key]
        try:
            r = subprocess.run(
                ["git", "--no-optional-locks", "-C", repo, "check-ignore", "-q", "--", key],
                capture_output=True, timeout=10,
            )
            res = (r.returncode == 0)
        except Exception:
            res = False
        if len(memo) < 4096:
            memo[key] = res
        return res

    def _schedule_ign_probe(self, repo: str, mask: int) -> None:
        if mask & (self._IN_CREATE | self._IN_MOVED_TO | self._IN_DELETE | self._IN_MOVED_FROM | self._IN_DELETE_SELF | self._IN_MOVE_SELF):
            with self._lock:
                self.probe_due[repo] = time.monotonic() + self.debounce
                self.stats["probes_scheduled"] += 1
        else:
            with self._lock:
                self.stats["modify_only_filtered"] += 1

    def _mark_dirty(self, repo: str, why: str = "event") -> None:
        mono = time.monotonic()
        with self._lock:
            st = self.states.get(repo)
            if st is None:
                return
            if st["dirty_since"] is None:
                st["dirty_since"] = mono
            st["last_event"] = mono
            st["why"] = why

    def _read_repo_fresh(self, repo: str) -> tuple[dict, float, float]:
        t0 = time.time()
        cfg = dict(self.app.config)
        reader = getattr(self.app, "process_reader", None)
        try:
            if reader is not None:
                res = reader.summary(repo, cfg, 60.0)
                row = res["row"]
                t1 = time.time()
                return row, t0, t1
            _FLEET_READ_LOCAL.deadline = time.monotonic() + 60.0
            try:
                row = repo_summary(repo, cfg)
            finally:
                try:
                    del _FLEET_READ_LOCAL.deadline
                except AttributeError:
                    pass
        except Exception as exc:
            row = {"path": repo, "name": os.path.basename(repo), "read_complete": False, "error": str(exc)}
        return row, t0, time.time()

    def _refresh_inventory(self) -> None:
        try:
            new_paths = self.app._discover()
        except Exception as exc:
            with self.app.lock:
                self.app.inventory_error = f"Fleet discovery failed: {exc}"
            return
        with self._lock:
            old_set = set(self.states.keys())
            new_set = set(new_paths)
            removed = old_set - new_set
            added = new_set - old_set
            for rp in removed:
                self._remove_repo_watches(rp)
                self.states.pop(rp, None)
                self.probe_due.pop(rp, None)
                self.ign_present.pop(rp, None)
            now_mono = time.monotonic()
            for ap in added:
                self.states[ap] = {
                    "dirty_since": now_mono,
                    "last_event": now_mono - self.debounce,
                    "inflight_since": None,
                    "row": None,
                    "read_started": None,
                    "read_completed": None,
                    "reads": 0,
                    "why": "repo_added",
                }
            self.stats["inventory_refreshes"] += 1
        for ap in added:
            self._watch_repo(ap)
        with self.app.lock:
            self.app.repo_paths = list(new_paths)
            self.app.inventory_error = None
            for rp in removed:
                self.app.rows.pop(rp, None)
            self.app.rows_dirty = True

    def _event_loop(self) -> None:
        import select
        import struct
        hdr = struct.calcsize("iIII")
        while not self._stop.is_set():
            try:
                r, _, _ = select.select([self._fd], [], [], 0.25)
            except (OSError, ValueError):
                break
            if not r:
                continue
            try:
                buf = os.read(self._fd, 1 << 20)
            except BlockingIOError:
                continue
            except OSError:
                break
            i = 0
            while i + hdr <= len(buf):
                wd, mask, _cookie, ln = struct.unpack_from("iIII", buf, i)
                name = buf[i + hdr:i + hdr + ln].split(b"\0", 1)[0].decode("utf-8", "replace")
                i += hdr + ln
                if mask & self._IN_Q_OVERFLOW:
                    self.inject_overflow()
                    continue
                with self._lock:
                    info = self.wd_map.get(wd)
                if info is None:
                    continue
                owner, d, kind = info
                if mask & self._IN_IGNORED:
                    with self._lock:
                        self.wd_map.pop(wd, None)
                        if owner in self.repo_watches:
                            self.repo_watches[owner].discard(wd)
                    continue
                if kind in ("root", "registry"):
                    if kind == "registry" or (mask & (self._IN_CREATE | self._IN_DELETE | self._IN_MOVED_TO | self._IN_MOVED_FROM)):
                        with self._lock:
                            self._inventory_dirty_at = time.monotonic()
                    continue
                pred = self.drop_event_predicate
                if pred is not None:
                    try:
                        if pred(owner, kind, name, mask):
                            with self._lock:
                                self.stats["events_dropped_by_hook"] += 1
                            continue
                    except Exception:
                        pass
                with self._lock:
                    self.stats["events_total"] += 1
                if name == ".gitignore" or (kind == "git" and name == "exclude"):
                    self.ignore_memo.pop(owner, None)
                if kind == "git" and (mask & self._IN_ISDIR) and (mask & (self._IN_CREATE | self._IN_MOVED_TO)) and name:
                    full_git = os.path.join(d, name)
                    if os.path.isdir(full_git) and not os.path.islink(full_git):
                        for dp, dirnames, _ in os.walk(full_git):
                            dirnames[:] = [dn for dn in dirnames if not os.path.islink(os.path.join(dp, dn))]
                            self._add_watch(owner, dp, "git")
                if kind == "git" and (name == "worktrees" or d.endswith("/worktrees") or "/worktrees/" in d):
                    if mask & (self._IN_CREATE | self._IN_MOVED_TO | self._IN_DELETE | self._IN_MOVED_FROM):
                        wt_meta = os.path.join(owner, ".git", "worktrees")
                        if os.path.isdir(wt_meta):
                            for dp, _, _ in os.walk(wt_meta):
                                self._add_watch(owner, dp, "git")
                        self._sync_linked_worktrees(owner)
                if kind == "ign":
                    if (mask & self._IN_ISDIR) and (mask & (self._IN_CREATE | self._IN_MOVED_TO)) and name:
                        full = os.path.join(d, name)
                        if name not in self._HEAVY_IGN_DIRS and not os.path.lexists(os.path.join(full, ".git")):
                            if self.repo_ign_subdirs.get(owner, 0) < self.ign_subdir_cap:
                                if self._add_watch(owner, full, "ign"):
                                    self.repo_ign_subdirs[owner] = self.repo_ign_subdirs.get(owner, 0) + 1
                    self._schedule_ign_probe(owner, mask)
                    continue
                if kind in ("wt", "wt_linked") and name:
                    isdir = bool(mask & self._IN_ISDIR)
                    full = os.path.join(d, name)
                    if kind == "wt" and self._name_ignored(owner, d, name, isdir):
                        if isdir and (mask & (self._IN_CREATE | self._IN_MOVED_TO)) and not os.path.lexists(os.path.join(full, ".git")):
                            self._watch_ignored_tree(owner, full)
                        self._schedule_ign_probe(owner, mask)
                        continue
                    if isdir and (mask & (self._IN_CREATE | self._IN_MOVED_TO)) and name != ".git" and not os.path.lexists(os.path.join(full, ".git")):
                        self._walk_worktree(owner, full, self.ignored_dirs_map.get(owner, set()), is_linked=(kind == "wt_linked"))
                self._mark_dirty(owner, why="event")

    def _reader_loop(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(0.05)
            if self._stop.is_set():
                break
            now = time.monotonic()
            todo = None
            probe = None
            with self._lock:
                for p, st in self.states.items():
                    if p in self.inflight:
                        continue
                    if st["dirty_since"] is not None and (now - st["last_event"] >= self.debounce or now - st["dirty_since"] >= self.max_latency):
                        st["inflight_since"] = st["dirty_since"]
                        st["dirty_since"] = None
                        todo = (p, st.pop("why", "event"))
                        break
                if todo is None:
                    for p, due in list(self.probe_due.items()):
                        st = self.states.get(p)
                        if st is None:
                            self.probe_due.pop(p, None)
                            continue
                        if due <= now and st["dirty_since"] is None and p not in self.inflight:
                            st["inflight_since"] = due - self.debounce
                            self.probe_due.pop(p, None)
                            probe = p
                            self.inflight.add(p)
                            break
                if todo is None and probe is None:
                    wall_now = time.time()
                    cands = [
                        (st["read_started"] or 0.0, p)
                        for p, st in self.states.items()
                        if st["dirty_since"] is None and p not in self.inflight
                    ]
                    if cands:
                        oldest_ts, oldest_p = min(cands)
                        overdue = (wall_now - oldest_ts) >= self.reconcile_cycle
                        if overdue or now >= self._next_reconcile:
                            step = self.reconcile_cycle / max(1, len(self.states))
                            self._next_reconcile = now + (0.2 if overdue else step)
                            todo = (oldest_p, "reconcile")
                if todo is not None:
                    self.inflight.add(todo[0])

            if probe is not None:
                try:
                    present = bool(GitRepo(probe).ignored_entries())
                except Exception:
                    present = None
                with self._lock:
                    self.inflight.discard(probe)
                    st = self.states.get(probe)
                    if st is not None:
                        st["inflight_since"] = None
                        self.stats["probes_run"] += 1
                        known = self.ign_present.get(probe)
                        if present is None or known is None or present != known:
                            self.stats["presence_flips"] += 1
                            st["dirty_since"] = st["dirty_since"] or time.monotonic()
                            st["last_event"] = time.monotonic() - self.debounce
                            st["why"] = "ignored_presence"
                continue

            if todo is not None:
                p, why = todo
                row, t0, t1 = self._read_repo_fresh(p)
                if row.get("read_complete") is not True or row.get("error"):
                    row = _invalidate_fleet_row(row, row.get("error") or "Repository inventory incomplete")
                    row["observation_basis"] = "error"
                with self._lock:
                    self.inflight.discard(p)
                    st = self.states.get(p)
                    if st is not None:
                        st["inflight_since"] = None
                        st["row"] = row
                        st["read_started"] = t0
                        st["read_completed"] = t1
                        st["reads"] += 1
                        self.ign_present[p] = self._row_has_ignored(row)
                        self.stats["reads_total"] += 1
                        self.stats["reads_by_reason"][why] = self.stats["reads_by_reason"].get(why, 0) + 1
                        if self.overflow_active and all(
                            (s["read_started"] or 0.0) >= self.overflow_started_wall
                            for s in self.states.values()
                        ):
                            self.overflow_active = False
                with self.app.lock:
                    if p in self.app.repo_paths:
                        self.app.rows[p] = dict(row)
                        self.app.rows_dirty = True
                if row.get("read_complete") is True:
                    expected_wt = int(row.get("extra_worktree_count") or 0)
                    if expected_wt != len(self.linked_worktrees.get(p, ())):
                        self._sync_linked_worktrees(p)

    def _rel_refresh_pass(self) -> int:
        import copy
        changed = 0
        with self._lock:
            paths = list(self.states.keys())
        for p in paths:
            if self._stop.is_set():
                break
            with self._lock:
                st = self.states.get(p)
                if not st or not st["row"] or st["dirty_since"] is not None or p in self.inflight:
                    continue
                if time.time() - (st["read_completed"] or 0.0) < self.rel_period:
                    continue
                row0 = st["row"]
            try:
                repo = GitRepo(p)
                lc = repo.last_commit()
                br = repo.branches()
            except Exception:
                continue
            with self._lock:
                st = self.states.get(p)
                if not st or st["row"] is not row0:
                    continue
                row = copy.deepcopy(row0)
                n = 0
                miss = 0
                cur = row.get("last_commit")
                if isinstance(cur, dict) and lc:
                    if cur.get("hash") == lc.get("hash"):
                        if cur.get("when") != lc.get("when"):
                            cur["when"] = lc["when"]
                            n += 1
                    else:
                        miss += 1
                bm = {(b.get("name"), b.get("oid")): b.get("last_commit_rel") for b in (br or [])}

                def _walk(o):
                    nonlocal n, miss
                    if isinstance(o, dict):
                        if "last_commit_rel" in o and "name" in o:
                            k = (o.get("name"), o.get("oid"))
                            if k in bm:
                                if o["last_commit_rel"] != bm[k]:
                                    o["last_commit_rel"] = bm[k]
                                    n += 1
                            else:
                                miss += 1
                        for v in o.values():
                            _walk(v)
                    elif isinstance(o, list):
                        for v in o:
                            _walk(v)

                _walk(row)
                if miss:
                    st["dirty_since"] = st["dirty_since"] or time.monotonic()
                    st["last_event"] = time.monotonic() - self.debounce
                    st["why"] = "relative_refresh_mismatch"
                elif n:
                    st["row"] = row
                    self.stats["rel_fields_updated"] += n
                    changed += 1
        with self._lock:
            self.stats["rel_passes"] += 1
        return changed

    def _rel_loop(self) -> None:
        while not self._stop.wait(self.rel_period):
            try:
                self._rel_refresh_pass()
            except Exception:
                pass

    def _build_stamped_rows(self, paths: list[str]) -> list[dict]:
        now = time.time()
        mono = time.monotonic()
        rows: list[dict] = []
        with self._lock:
            for p in paths:
                st = self.states.get(p)
                if st is None or st["row"] is None:
                    r = {
                        "path": p, "name": os.path.basename(p),
                        "read_complete": False, "error": "Initial inspection pending",
                        "last_read_at": None, "last_checked_at": None,
                        "observation_basis": "initial",
                    }
                    rows.append(r)
                    continue
                r = dict(st["row"])
                r["last_read_at"] = self._iso(st["read_started"])
                pend = [
                    x for x in (
                        st["dirty_since"],
                        st.get("inflight_since"),
                        (self.probe_due[p] - self.debounce) if p in self.probe_due else None,
                    ) if x is not None
                ]
                if self.watch_errors.get(p, 0) > 0:
                    # Edge case (d): watch-error rows mark honest unknown (never falsely fresh ALLOW)
                    r = _invalidate_fleet_row(r, "Repository watch error; current state is unknown")
                    r["last_read_at"] = self._iso(st["read_started"])
                    r["last_checked_at"] = r["last_read_at"]
                    r["observation_basis"] = "watch_unhealthy"
                elif self.overflow_active:
                    r["last_checked_at"] = r["last_read_at"]
                    r["observation_basis"] = "watch_overflow_recovering"
                elif not pend and self.watch_healthy(p):
                    r["last_checked_at"] = self._iso(now)
                    r["observation_basis"] = "watched_unchanged"
                elif self.watch_healthy(p):
                    first_change = now - (mono - min(pend))
                    stamp = max(first_change, st["read_started"] or 0.0)
                    r["last_checked_at"] = self._iso(stamp)
                    r["observation_basis"] = "change_pending"
                else:
                    r["last_checked_at"] = r["last_read_at"]
                    r["observation_basis"] = "watch_unhealthy"
                rows.append(r)
        return rows

    def stamp_state(self, state: dict) -> dict:
        """Apply live watch-attested check stamps onto an in-memory fleet state for HTTP /api/fleet."""
        paths = [r.get("path") for r in state.get("repos", []) if r.get("path")]
        if not paths:
            return state
        stamped = self._build_stamped_rows(paths)
        by_path = {r["path"]: r for r in stamped}
        new_rows = []
        for orig in state.get("repos", []):
            st_row = by_path.get(orig.get("path"))
            if st_row is None:
                new_rows.append(orig)
            else:
                merged = dict(st_row)
                for k, v in orig.items():
                    if k not in merged:
                        merged[k] = v
                new_rows.append(merged)
        state = dict(state)
        state["repos"] = new_rows
        for source, target in (("last_read_at", "oldest_full_read_at"), ("last_checked_at", "oldest_check_at")):
            stamps = [r.get(source) for r in new_rows]
            state[target] = min(stamps) if stamps and all(stamps) else None
        state["event_scheduler"] = self.snapshot_stats()
        return state

    def snapshot_stats(self) -> dict:
        with self._lock:
            return {
                "mode": "events",
                "watches_total": len(self.wd_map),
                "repos_watched": len(self.states),
                "watch_error_repos": {k: v for k, v in self.watch_errors.items() if v > 0},
                "overflow_active": self.overflow_active,
                "overflow_count": self.overflow_count,
                "reconcile_cycle_seconds": self.reconcile_cycle,
                "debounce_seconds": self.debounce,
                "stats": dict(self.stats),
            }

    def publish_once(self) -> dict:
        with self.app.lock:
            paths = list(self.app.repo_paths)
        rows = self._build_stamped_rows(paths)
        with self.app.lock:
            for r in rows:
                if r.get("path") in paths:
                    self.app.rows[r["path"]] = r
            state = self.app._assemble(paths)
            for source, target in (("last_read_at", "oldest_full_read_at"), ("last_checked_at", "oldest_check_at")):
                stamps = [r.get(source) for r in rows]
                state[target] = min(stamps) if stamps and all(stamps) else None
            state["event_scheduler"] = self.snapshot_stats()
            self.app.state = state

        now_mono = time.monotonic()
        should_write = True
        reason = "events_tick"
        if self.app.publish_on_change:
            elapsed = now_mono - self.app._last_disk_publish_mono if self.app._last_disk_publish_mono > 0 else float("inf")
            if self.app._last_disk_publish_mono == 0.0:
                should_write = True
                reason = "initial"
            elif self.app._pending_substantive_write and elapsed >= self.app.publish_min_interval:
                should_write = True
                reason = "substantive_change"
            elif elapsed >= self.app.publish_heartbeat:
                should_write = True
                reason = "heartbeat"
            else:
                should_write = False
                self.app.publish_stats["skipped_unchanged"] += 1

        if should_write:
            hb_iso = datetime.now(timezone.utc).isoformat()
            with self.app.lock:
                self.app._last_heartbeat_at = hb_iso
                self.app._last_publish_reason = reason
                self.app._last_disk_publish_mono = now_mono
                if reason in ("initial", "substantive_change", "events_tick"):
                    self.app._pending_substantive_write = False
                    self.app.publish_stats["substantive_writes"] += 1
                elif reason == "heartbeat":
                    self.app.publish_stats["heartbeat_writes"] += 1
                self.app.publish_stats["disk_writes"] += 1
                state = dict(state)
                state["content_revision"] = self.app._content_revision
                state["heartbeat_at"] = hb_iso
                state["publish_reason"] = reason
                state["publish_stats"] = dict(self.app.publish_stats)
                self.app.state = state
            try:
                atomic_write_text(
                    os.path.join(self.app.outdir, "git-real-fleet.json"),
                    json.dumps(state, indent=2) + "\n",
                )
                if not self.app.config.get("quick"):
                    atomic_write_text(
                        os.path.join(self.app.outdir, "git-real-fleet.html"),
                        render_fleet_html(state, self.app.port, self.app.interval),
                    )
            except OSError as exc:
                with self.app.lock:
                    self.app.state = dict(
                        self.app.state, read_complete=False,
                        read_errors=[f"Fleet snapshot publication failed: {exc}"],
                    )
        return self.app.state

    def _publisher_loop(self) -> None:
        while not self._stop.is_set():
            now_mono = time.monotonic()
            need_inv = False
            with self._lock:
                if self._inventory_dirty_at is not None and now_mono - self._inventory_dirty_at >= self.debounce:
                    self._inventory_dirty_at = None
                    need_inv = True
                elif now_mono - self._last_inventory_check >= self.inventory_period:
                    need_inv = True
            if need_inv:
                self._last_inventory_check = now_mono
                self._refresh_inventory()
            try:
                self.publish_once()
            except Exception:
                pass
            self._stop.wait(self.publish_period)

    def start(self) -> dict:
        import concurrent.futures
        paths = list(self.app.repo_paths)
        with self._lock:
            for p in paths:
                self.states[p] = {
                    "dirty_since": None, "last_event": None, "inflight_since": None,
                    "row": None, "read_started": None, "read_completed": None, "reads": 0,
                }
        # Watch root directory (for new/removed repos) and registry file's parent dir
        self._add_watch("__root__", self.app.root, "root")
        if self.app.registry_file:
            reg_dir = os.path.dirname(os.path.abspath(self.app.registry_file))
            if os.path.isdir(reg_dir):
                self._add_watch("__registry__", reg_dir, "registry")
        for p in paths:
            self._watch_repo(p)
        # Start event loop BEFORE bootstrap read so events arriving during bootstrap are never missed
        t_ev = threading.Thread(target=self._event_loop, daemon=True, name="gitreal-events-inotify")
        t_ev.start()
        self._threads.append(t_ev)

        # Bootstrap: one parallel read of all repos (4 workers keeps RSS well below 626 MiB)
        workers = min(4, max(1, len(paths)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(self._read_repo_fresh, paths))
        with self._lock:
            for p, (row, t0, t1) in zip(paths, results):
                if row.get("read_complete") is not True or row.get("error"):
                    row = _invalidate_fleet_row(row, row.get("error") or "Repository inventory incomplete")
                    row["observation_basis"] = "error"
                st = self.states[p]
                st["row"] = row
                st["read_started"] = t0
                st["read_completed"] = t1
                st["reads"] += 1
                self.ign_present[p] = self._row_has_ignored(row)
                self.stats["reads_total"] += 1
                self.stats["reads_by_reason"]["bootstrap"] = self.stats["reads_by_reason"].get("bootstrap", 0) + 1
                if st["dirty_since"] is not None and st["last_event"] is not None and time.monotonic() - st["last_event"] > 5.0:
                    st["dirty_since"] = None
            self._last_inventory_check = time.monotonic()
            step = self.reconcile_cycle / max(1, len(paths))
            self._next_reconcile = time.monotonic() + step

        self.app.event_engine = self
        state = self.publish_once()

        for i in range(self.readers):
            tr = threading.Thread(target=self._reader_loop, daemon=True, name=f"gitreal-events-reader-{i}")
            tr.start()
            self._threads.append(tr)
        for fn, name in ((self._rel_loop, "gitreal-events-rel"), (self._publisher_loop, "gitreal-events-pub")):
            th = threading.Thread(target=fn, daemon=True, name=name)
            th.start()
            self._threads.append(th)
        return state

    def stop(self) -> None:
        self._stop.set()
        for th in self._threads:
            th.join(timeout=2.0)
        try:
            os.close(self._fd)
        except OSError:
            pass


_FLEET_ACCESS_MODULES = {}
_FLEET_ACCESS_LOCK = threading.Lock()


def _fleet_access_module():
    """Load the paid add-on's access module from beside this file, never via sys.path.

    The free core has no network client. Only an installed Fleet add-on brings
    fleet_access.py; without the add-on nothing is imported and nothing is contacted.
    """
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "fleet_access.py")
    with _FLEET_ACCESS_LOCK:
        if path not in _FLEET_ACCESS_MODULES:
            if os.path.islink(path) or not os.path.isfile(path):
                return None
            import importlib.util
            spec = importlib.util.spec_from_file_location("gitreal_fleet_access", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _FLEET_ACCESS_MODULES[path] = module
        return _FLEET_ACCESS_MODULES[path]


_FLEET_STATUS_SEEN = []


def fleet_addon_status():
    """(permitted, message) for the paid Fleet add-on; logs each change of state once."""
    status = _fleet_addon_status()
    with _FLEET_ACCESS_LOCK:
        if _FLEET_STATUS_SEEN[-1:] != [status]:
            _FLEET_STATUS_SEEN[:] = [status]
            print("[gitreal] " + status[1], file=sys.stderr, flush=True)
    return status


def _fleet_addon_status():
    """(permitted, message) for the paid Fleet add-on. Every failure keeps it closed."""
    module = None
    try:
        module = _fleet_access_module()
        if module is None:
            return False, "Fleet add-on is incomplete (its access module is missing); serving the free fleet page."
        module.guard().check()
        message = getattr(module, "success_message", None)
        return True, message() if callable(message) else "Fleet add-on: access verified."
    except Exception as exc:
        failure = getattr(module, "Failure", None)
        if isinstance(failure, type) and isinstance(exc, failure):
            return False, exc.public_message + " Serving the free fleet page."
        return False, "Fleet add-on access could not be verified. Serving the free fleet page."


def _fleet_health(state: dict):
    """Check the current read and loaded code without rescanning or publishing."""
    complete = state.get("read_complete") is True and not state.get("read_errors")
    try:
        with open(__file__, "rb") as source:
            current = hashlib.sha256(source.read()).hexdigest() == ENGINE_SOURCE_SHA256
    except OSError:
        current = False
    reason = "stale_source" if not current else (None if complete else "incomplete_read")
    return (503 if reason else 200), {
        "status": "degraded" if reason else "ok",
        "reason": reason,
        "read_complete": complete,
        "runtime_pid": os.getpid(),
        "engine_source_sha256": ENGINE_SOURCE_SHA256,
    }


def make_fleet_handler(app: "FleetApp"):
    import urllib.parse

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json", headers=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(data)

        def _static(self, rel):
            # Only the installed fleet bundle is public. Resolve against its own
            # mount, not the repository root: encoded traversal and escaping
            # symlinks must never expose source, Git metadata or private kits.
            if rel == "favicon.ico":
                try:
                    rel = getattr(_fleet_access_module(), "DASHBOARD_ICON", "")
                except Exception:
                    return False
            if rel == "fleet.html":
                mount_rel = ""
            elif rel.startswith("app/"):
                mount_rel = "app"
            elif rel.startswith("assets/grid/"):
                mount_rel = os.path.join("assets", "grid")
            else:
                return False
            base = os.path.dirname(os.path.realpath(__file__))
            mount = os.path.join(base, mount_rel) if mount_rel else base
            try:
                full = os.path.realpath(os.path.join(base, rel))
            except (OSError, ValueError):
                return False
            if os.path.commonpath((full, mount)) != mount:
                return False
            types = {".html": "text/html; charset=utf-8",
                     ".css": "text/css; charset=utf-8",
                     ".mjs": "text/javascript; charset=utf-8",
                     ".woff2": "font/woff2", ".png": "image/png",
                     ".webp": "image/webp", ".txt": "text/plain; charset=utf-8"}
            ctype = types.get(os.path.splitext(full)[1].lower())
            if not ctype or not os.path.isfile(full):
                return False
            if not fleet_addon_status()[0]:
                # Paid add-on locked (no, invalid, revoked or unverifiable access):
                # behave exactly as if it were not installed. "/" falls back to the
                # free built-in page; every add-on asset answers 404.
                return False
            try:
                with open(full, "rb") as source:
                    body = source.read()
            except OSError:
                return False
            headers = None
            if rel == "fleet.html":
                headers = {"Content-Security-Policy": "default-src 'self'; connect-src 'self'; "
                           "img-src 'self' data:; font-src 'self'; style-src 'self' 'unsafe-inline'; "
                           "script-src 'self'; object-src 'none'; base-uri 'none'"}
            self._send(200, body, ctype, headers)
            return True

        def do_GET(self):
            port = self.server.server_port
            hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if port == 80:
                hosts.update({"127.0.0.1", "localhost"})
            host = self.headers.get("Host", "").lower()
            origin = self.headers.get("Origin")
            if host not in hosts or (origin is not None and origin.lower() not in {"http://" + h for h in hosts}):
                self._send(403, json.dumps({"error": "local dashboard origin required"}))
                return
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.scheme or parsed.netloc:
                self._send(404, json.dumps({"error": "not found"}))
            elif parsed.path in ("/", "/index.html"):
                if not self._static("fleet.html"):
                    # A standalone copy of gitreal.py still works without the
                    # optional bundled UI, as do saved, self-contained snapshots.
                    self._send(200, render_fleet_html(app.get_state(), port, app.interval), "text/html; charset=utf-8")
            elif parsed.path == "/api/health":
                code, health = _fleet_health(app.get_state())
                self._send(code, json.dumps(health))
            elif parsed.path == "/api/fleet":
                self._send(200, json.dumps(app.get_state()))
            elif parsed.path == "/api/repo":
                path = urllib.parse.parse_qs(parsed.query).get("path", [""])[0]
                self._send(200, json.dumps(app.repo_state(path)))
            elif parsed.path == "/api/fleet-addon":
                # No reason, credential or account data crosses the loopback boundary.
                self._send(200, json.dumps({"active": fleet_addon_status()[0]}))
            elif self._static(urllib.parse.unquote(parsed.path.lstrip("/"))):
                pass
            else:
                self._send(404, json.dumps({"error": "not found"}))

        # Read-only dashboard: no write endpoints.

    return H


def run_fleet(args, root: str):
    factory = globals().get("FleetProcessReader")
    if args.once or factory is None:
        return _run_fleet(args, root)
    import signal
    reader = None
    previous = signal.getsignal(signal.SIGTERM)

    def terminate(signum, frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, terminate)
        reader = factory()
        return _run_fleet(args, root, reader)
    except KeyboardInterrupt:
        print("\n[gitreal] fleet stopped.")
    finally:
        if reader is not None:
            reader.close()
        signal.signal(signal.SIGTERM, previous)


def _run_fleet(args, root: str, process_reader=None):
    pinned = []
    registry_paths = None
    repos_file = getattr(args, "repos_file", None)
    if not repos_file:
        default_projection = os.path.join(root, "governance", "generated", "REPOSITORY_FLEET.json")
        if os.path.lexists(default_projection):
            repos_file = default_projection
    try:
        if repos_file:
            registry_paths = load_registry_repo_paths(repos_file)
        else:
            pin_file = os.path.join(root, OUTPUT_DIRNAME, "fleet.json")
            if os.path.lexists(pin_file):
                pinned = load_registry_repo_paths(pin_file, relative_root=root)
        use_events = bool(getattr(args, "events", False)) and not bool(getattr(args, "once", False))
        app = FleetApp(
            root, args.port, args.interval, pinned=pinned, registry_paths=registry_paths,
            registry_file=repos_file,
            publish_on_change=getattr(args, "publish_on_change", False),
            publish_heartbeat=getattr(args, "publish_heartbeat", 300.0),
            publish_min_interval=getattr(args, "publish_min_interval", 10.0),
            outdir=getattr(args, "outdir", None),
        )
        app.config.update(quick=getattr(args, "quick", False))
        if not args.once:
            app.summary_cache = FleetSummaryCache(root)
            app.process_reader = process_reader
            if process_reader is not None:
                app.summary_cache.summary_runner = process_reader.summary
        if not use_events:
            app.rescan()
    except (OSError, ValueError) as exc:
        print(f"[gitreal] fleet input/refresh failed: {exc}", file=sys.stderr)
        sys.exit(2)
    t = app.state.get("totals", {})

    if args.once:
        print(f"[gitreal] FLEET snapshot result: {app.outdir}/git-real-fleet.json")
        print(f"           {t.get('repos',0)} repos | {t.get('dirty_repos',0)} dirty | {t.get('total_side_branches',0)} side-branches")
        if app.registry_authority:
            print(f"           registry authority | drift_unregistered={t.get('drift_unregistered',0)} "
                  f"| drift_missing={t.get('drift_missing',0)}")
        rc = 0 if app.state.get("read_complete") is True else 2
        if app.state.get("read_errors"):
            print("           incomplete: " + "; ".join(app.state["read_errors"]))
        if args.fail_under is not None:
            low = [r for r in app.state["repos"] if (r.get("safe_commit") or 0) < args.fail_under]
            if low:
                print(f"           !! {len(low)} repo(s) below safe-commit {args.fail_under}")
                rc = max(rc, 1)
        sys.exit(rc)

    print(f"GIT_REAL v{VERSION}  ·  FLEET")
    print(f"  root     : {root}")
    print(f"  repos    : {t.get('repos',0)} discovered")
    print(f"  outputs  : {app.outdir}/git-real-fleet.html  +  git-real-fleet.json")
    stop_event = threading.Event()
    worker = None
    httpd = None

    def loop():
        # Start checks on a fixed cadence; a slow scan consumes the wait instead
        # of adding its full duration to the configured interval.
        period = max(0.05, min(10.0, args.interval / 3))
        next_check = time.monotonic() + period
        while not stop_event.is_set():
            stop_event.wait(max(0, next_check - time.monotonic()))
            if not stop_event.is_set():
                next_check = time.monotonic() + period
                app.rescan(wait=False)
    event_engine = None
    try:
        if use_events:
            event_engine = FleetEventEngine(
                app,
                debounce=getattr(args, "events_debounce", 1.5),
                max_latency=getattr(args, "events_max_latency", 10.0),
                reconcile_cycle=getattr(args, "reconcile_cycle", 720.0),
            )
            event_engine.start()
        else:
            worker = threading.Thread(target=loop, daemon=True)
            worker.start()
        if not args.no_server:
            try:
                httpd = ThreadingHTTPServer((FLEET_BIND_HOST, args.port), make_fleet_handler(app))
                print(f"  dashboard: http://{FLEET_BIND_HOST}:{httpd.server_port}")
            except OSError as e:
                print(f"  [!] could not bind port {args.port}: {e}")
        print("  (Ctrl+C to stop)\n")
        if httpd:
            httpd.serve_forever()
        else:
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        print("\n[gitreal] fleet stopped.")
    finally:
        stop_event.set()
        if event_engine is not None:
            try:
                event_engine.stop()
            except Exception:
                pass
        if worker is not None:
            try:
                worker.join(timeout=2)
            except RuntimeError:
                pass  # A thread whose start failed cannot be joined.
        if httpd:
            httpd.server_close()


# ----------------------------------------------------------------------------
# agent wiring  (--wire-agents): install the GIT_REAL hook into agent rule files
# ----------------------------------------------------------------------------
WIRE_BEGIN = "<!-- GIT_REAL hook -->"
WIRE_END = "<!-- /GIT_REAL -->"
# Fixed basenames, complete preflight and alias rejection bound instruction writes.
WIRE_TARGETS = ("CLAUDE.md", "AGENTS.md", ".cursorrules")
WIRE_DEFAULT = "AGENTS.md"   # created if none of the targets exist yet


def wire_block() -> str:
    """The managed agent-hook block. Points agents at .git-real/git-real.json so they read
    the verdict before commit/discard. Delimited by WIRE_BEGIN / WIRE_END for idempotent
    replacement. Plain hyphens only (no em-dashes)."""
    return "\n".join([
        WIRE_BEGIN,
        "## Git safety (GIT_REAL)",
        "",
        "Before a Git action, request fresh, operation-specific evidence for the actual repo root:",
        "",
        "1. Run `python gitreal.py . --quick --once` and read `.git-real/git-real.json`,",
        "   or call the MCP tool now. A watcher or earlier snapshot is not a substitute.",
        "2. Require schema_version=2, the intended root, read_complete=true and no read_errors.",
        "   Commit only the inspected index when actions.commit_index has safe=true and decision=ALLOW.",
        "3. Discard requires an explicit operation: discard_tracked (restore from index),",
        "   clean_untracked (-fd), clean_ignored (-fdx), reset_hard with target commit, or",
        "   drop_stash with selected stash ref. Use is_safe_to_discard(path, operation, target)",
        "   or CLI --quick --json --operation NAME [--target VALUE]. Require safe=true and ALLOW.",
        "   Legacy scores are summaries only; the generic discard score never grants GO.",
        "",
        "Filename hints, ignored status, working-tree stash copies and reflogs are not recovery proof.",
        "No result approves amend, commit -a, force-push, another checkout target, or recursive/extra-force flags.",
        "Use the resolved reset OID and follow the owner's authorization; preserve unsupported/unknown work.",
        "Snapshots do not lock future writers or verify remote servers. Recheck after any state change.",
        "Reconnect MCP after source upgrades; source-change detection blocks an outdated loaded process.",
        WIRE_END,
    ])


def _wire_read(path: str) -> tuple[bytes, tuple] | None:
    """Read one regular, singly linked file without following its final symlink."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise OSError(f"Refusing aliased or nonregular agent instruction file: {path}")
    identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source:
        opened = os.fstat(source.fileno())
        if identity(opened) != identity(before):
            raise OSError(f"Agent instruction file changed before reading: {path}")
        data = source.read()
        if identity(os.fstat(source.fileno())) != identity(opened):
            raise OSError(f"Agent instruction file changed while reading: {path}")
    return data, identity(opened)


def _wire_plan(path: str, block: str) -> dict:
    original = _wire_read(path)
    data = original[0] if original is not None else b""
    lines = data.splitlines(keepends=True)
    newline = b"\n"
    for line in lines:
        if line.endswith(b"\r\n"):
            newline = b"\r\n"
            break
        if line.endswith((b"\n", b"\r")):
            newline = line[-1:]
            break
    replacement = block.encode("utf-8").replace(b"\n", newline)
    begin, end = WIRE_BEGIN.encode(), WIRE_END.encode()
    if begin in data or end in data:
        starts, ends, offset = [], [], 0
        for index, line in enumerate(lines):
            text = line.rstrip(b"\r\n")
            bom = 3 if index == 0 and text.startswith(b"\xef\xbb\xbf") else 0
            text = text[bom:]
            if text == begin:
                starts.append(offset + bom)
            if text == end:
                ends.append(offset + bom + len(end))
            offset += len(line)
        if (len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]
                or data.count(begin) != 1 or data.count(end) != 1):
            raise OSError(f"Agent instruction markers must be one ordered pair on complete lines: {path}")
        updated = data[:starts[0]] + replacement + data[ends[0]:]
        action = "unchanged" if updated == data else "updated"
    else:
        separator = b"" if not data or data.endswith(newline * 2) else (newline if data.endswith(newline) else newline * 2)
        updated = data + separator + replacement + newline
        action = "created" if original is None else "inserted"
    return {"original": original, "updated": updated, "action": action}


def _wire_apply(path: str, plan: dict) -> str:
    if _wire_read(path) != plan["original"]:
        raise OSError(f"Agent instruction file changed after preflight: {path}")
    if plan["action"] == "unchanged":
        return "unchanged"
    if plan["original"] is None:
        # Exclusive creation cannot replace a file that appeared after preflight.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags, 0o666)
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(plan["updated"])
        return "created"
    descriptor, temporary = tempfile.mkstemp(prefix=".gitreal-wire-", dir=os.path.dirname(path) or ".")
    temporary_stat = os.fstat(descriptor)
    temporary_identity = (temporary_stat.st_dev, temporary_stat.st_ino)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(plan["updated"])
        os.chmod(temporary, stat.S_IMODE(plan["original"][1][2]))
        if _wire_read(path) != plan["original"]:
            raise OSError(f"Agent instruction file changed before replacement: {path}")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            try:
                remaining = os.lstat(temporary)
            except FileNotFoundError:
                pass
            else:
                if (remaining.st_dev, remaining.st_ino) == temporary_identity:
                    os.unlink(temporary)
    return plan["action"]


def _wire_one(path: str, block: str) -> str:
    """Preserve bytes outside one managed range; return its actual write result."""
    return _wire_apply(path, _wire_plan(path, block))


def wire_agents(root: str) -> dict:
    """Idempotently install the GIT_REAL agent hook into the repo's agent rule files.
    Updates every one of CLAUDE.md / AGENTS.md / .cursorrules that already exists; if none
    exist, creates AGENTS.md. Preflight every selected file before applying edits.
    Returns {filename: action}. This is not a multi-file transaction or writer lock."""
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise OSError(f"Agent wiring requires an existing directory: {root}")
    block = wire_block()
    existing = [n for n in WIRE_TARGETS if os.path.lexists(os.path.join(root, n))]
    targets = existing or [WIRE_DEFAULT]
    plans = {name: _wire_plan(os.path.join(root, name), block) for name in targets}
    return {name: _wire_apply(os.path.join(root, name), plans[name]) for name in targets}


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(prog="gitreal", description="GIT_REAL - git situational awareness for humans and agents.")
    ap.add_argument("path", nargs="?", default=None, help="folder to watch (default: current dir for diagnostics)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--interval", type=float, default=DEFAULT_INTERVAL)
    ap.add_argument("--poll", action="store_true", help="force polling watcher (use on /mnt/c or network drives)")
    ap.add_argument("--publish-on-change", action="store_true", help="write fleet JSON/HTML only on substantive change or heartbeat")
    ap.add_argument("--publish-heartbeat", type=float, default=300.0, help="heartbeat disk publish interval in seconds for --publish-on-change")
    ap.add_argument("--publish-min-interval", type=float, default=10.0, help="minimum seconds between disk writes for --publish-on-change")
    ap.add_argument("--events", action="store_true", help="FLEET mode: opt-in event-driven (inotify + rolling reconcile) scheduler")
    ap.add_argument("--outdir", default=None, help="FLEET mode: override output directory for git-real-fleet.json/.html")
    ap.add_argument("--reconcile-cycle", type=float, default=720.0, help="FLEET --events: full-fleet rolling reconcile cycle in seconds")
    ap.add_argument("--events-debounce", type=float, default=1.5, help="FLEET --events: per-repo event debounce seconds")
    ap.add_argument("--events-max-latency", type=float, default=10.0, help="FLEET --events: max event coalescing latency seconds")
    ap.add_argument("--no-server", action="store_true", help="write files only, no dashboard server")
    ap.add_argument("--once", action="store_true", help="generate output once and exit")
    ap.add_argument("--quick", action="store_true", help="inventory only; defer deep stash and push-weight telemetry")
    ap.add_argument("--json", dest="json_output", action="store_true",
                    help="print a fresh JSON snapshot without writing dashboard files")
    ap.add_argument("--operation", choices=tuple(ACTION_SCOPES), help="assess one exact operation without executing it")
    ap.add_argument("--stage-path", action="append", default=[], help="pathspec for --operation stage_paths; repeat for multiple pathspecs")
    ap.add_argument("--target", help="exact refs/heads/<name> for branch/origin checks, reset commit or selected stash ref")
    ap.add_argument("--expect-binding", help="fail closed unless a fresh ref-operation input_binding matches this digest")
    ap.add_argument("--request-id", help="echo a caller's unique refresh token in the snapshot")
    ap.add_argument("--init", action="store_true", help="git init if PATH is not a repo")
    ap.add_argument("--all", "--fleet", dest="all", action="store_true",
                    help="FLEET mode: scan PATH for ALL git repos and show the multi-repo command center")
    ap.add_argument("--repos-file", default=None,
                    help="FLEET registry authority: JSON projection with repositories[] or repos[]")
    ap.add_argument("--fail-under", type=int, default=None, metavar="N",
                    help="guardrail (with --once): exit 1 if safe-commit < N (use as a pre-commit hook)")
    ap.add_argument("--wire-agents", action="store_true",
                    help="install the GIT_REAL hook into CLAUDE.md / AGENTS.md / .cursorrules "
                         "(idempotent; creates AGENTS.md if none exist) and exit")
    args = ap.parse_args()
    if not (0 < args.interval < float("inf")):
        ap.error("--interval must be finite and greater than zero")
    if args.json_output and (args.init or args.wire_agents):
        ap.error("--json cannot initialize Git or write agent instructions")
    if args.repos_file and not args.all:
        ap.error("--repos-file requires --fleet")
    if args.target is not None and args.operation not in ("reset_hard", "drop_stash", *REF_ACTIONS):
        ap.error("--target requires an exact target-bearing operation")
    if args.expect_binding is not None and args.operation not in REF_ACTIONS:
        ap.error("--expect-binding requires a branch/integration/origin-push assessment")
    if args.operation and (args.init or args.wire_agents):
        ap.error("read-only operation assessments cannot initialize Git or write agent instructions")
    if args.stage_path and args.operation != "stage_paths":
        ap.error("--stage-path requires --operation stage_paths")
    if args.operation == "stage_paths" and not args.stage_path:
        ap.error("--operation stage_paths requires at least one --stage-path")
    if args.operation == "stage_paths" and not args.json_output:
        ap.error("--operation stage_paths requires --json")
    if args.operation and not (args.once or args.json_output):
        ap.error("--operation requires --once or --json")
    if args.all and (args.json_output or args.operation or args.target):
        ap.error("--json and operation checks require one explicit repository")

    if args.path is not None and not args.path.strip():
        ap.error("path cannot be empty or whitespace")
    if args.path is None and args.operation:
        ap.error("--operation requires an explicit repository path")
    if args.operation in REF_ACTIONS and not (args.request_id or "").strip():
        ap.error("ref checks require a fresh --request-id")
    root = os.path.abspath(os.path.expanduser(args.path or "."))
    if not os.path.isdir(root):
        print(f"[gitreal] not a directory: {root}", file=sys.stderr)
        sys.exit(1)

    if args.wire_agents:
        try:
            results = wire_agents(root)
        except OSError as exc:
            print(f"[gitreal] agent wiring failed: {exc}", file=sys.stderr)
            sys.exit(1)
        for name, action in results.items():
            print(f"[gitreal] {action:9} {os.path.join(root, name)}")
        print("[gitreal] agent hook points at .git-real/git-real.json - "
              "agents read it before commit/discard")
        sys.exit(0)


    if args.all:
        run_fleet(args, root)
        return

    if args.json_output:
        if args.operation == "stage_paths":
            state = stage_paths_state(root, args.stage_path, quick=args.quick, request_id=args.request_id)
        else:
            state = build_state(GitRepo(root), {"quick": args.quick, "request_id": args.request_id,
                                                "path_defaulted": args.path is None,
                                                "operation": args.operation, "target": args.target,
                                                "expected_binding": args.expect_binding})
            if args.operation and "requested_action" not in state:
                requested_action(state, args.operation, args.target, args.expect_binding)
        print(json.dumps(state, ensure_ascii=True))
        if not state.get("read_complete"):
            sys.exit(2)
        if args.operation and not state["requested_action"]["safe"]:
            sys.exit(1)
        if args.fail_under is not None and state["scores"]["safe_commit"] < args.fail_under:
            sys.exit(1)
        return

    app = App(root, args.port, args.interval)
    app.config.update(quick=args.quick, request_id=args.request_id, operation=args.operation,
                      path_defaulted=args.path is None,
                      target=args.target, expected_binding=args.expect_binding)

    if args.init and not app.repo.is_repo():
        print(f"[gitreal] git init {root}")
        app.repo.init()

    app.rescan()
    s = app.state
    sc = s.get("scores", {})
    if args.operation and "requested_action" not in s:
        requested_action(s, args.operation, args.target, args.expect_binding)
        app._write_outputs()

    if args.once:
        print(f"[gitreal] snapshot written to {app.outdir}/")
        print(f"           safe-commit {sc.get('safe_commit')}% ({sc.get('safe_commit_label')}) | "
              f"safe-discard {sc.get('safe_delete')}% ({sc.get('safe_delete_label')})")
        rc = 0 if s.get("read_complete") else 2
        if args.operation and not s["requested_action"]["safe"]:
            rc = max(rc, 1)
        if args.fail_under is not None and (sc.get("safe_commit") or 0) < args.fail_under:
            print(f"           !! safe-commit {sc.get('safe_commit')}% is below --fail-under {args.fail_under}")
            rc = max(rc, 1)
        sys.exit(rc)

    # auto-detect WSL /mnt path -> polling is more reliable there
    use_poll = args.poll or root.startswith("/mnt/")

    print(f"GIT_REAL v{VERSION}")
    print(f"  watching : {root}")
    print(f"  outputs  : {app.outdir}/git-real.html  +  git-real.json")
    print(f"  watcher  : {'polling' if use_poll else 'watchdog (events)'}")

    stop_event = threading.Event()
    watcher = None
    safety_thread = None
    httpd = None
    try:
        if not use_poll:
            try:
                watcher = start_watchdog(app)
            except Exception:  # noqa: BLE001
                print("  watchdog not available -> falling back to polling")
                use_poll = True
        if use_poll:
            watcher = start_polling(app, stop_event)
        # periodic safety rescan catches index/commit changes that emit no fs events
        def safety():
            while not stop_event.is_set():
                stop_event.wait(max(8, app.interval * 2))
                if not stop_event.is_set():
                    app.rescan()
        safety_thread = threading.Thread(target=safety, daemon=True)
        safety_thread.start()

        if not args.no_server:
            try:
                httpd = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app))
                print(f"  dashboard: http://127.0.0.1:{args.port}")
            except OSError as e:
                print(f"  [!] could not bind port {args.port}: {e} (use --port N or --no-server)")
        print("  (Ctrl+C to stop)\n")

        if httpd:
            httpd.serve_forever()
        else:
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        print("\n[gitreal] stopped.")
    finally:
        stop_event.set()
        if watcher is not None:
            if hasattr(watcher, "stop"):
                watcher.stop()
            watcher.join(timeout=2)
        if safety_thread is not None:
            safety_thread.join(timeout=2)
        if httpd:
            # serve_forever has already unwound in this thread. Release our
            # socket explicitly; shutdown alone does not close it.
            httpd.server_close()


if __name__ == "__main__":
    main()
