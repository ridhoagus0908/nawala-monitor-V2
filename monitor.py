
"""V2: read a public, versioned blocklist snapshot, compare up to 12 hostnames locally,
and POST only results to the existing Apps Script bridge. No secrets or domains in logs.
Runs on GitHub-hosted runners, never needs Python running on the user's laptop.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import tarfile
import urllib.request
from typing import BinaryIO

BASE = "https://api.github.com/repos/Skiddle-ID/blocklist"
UA = "NawalaMonitorV2-Personal/2.0"
DOMAIN_FILE = re.compile(r"^(?:domains(?:_\d+)?|situs_judi(?:_\d+)?)\.txt$")
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\Z")
MAX_DOMAINS = 12
MAX_SOURCE_AGE = 3 * 3600
MAX_ARCHIVE_BYTES = 800_000_000
MAX_FILE_BYTES = 100_000_000
MIN_LINES = 1_000_000


def headers() -> dict[str, str]:
    return {"User-Agent": UA, "Accept": "application/vnd.github+json"}


def json_request(url: str, data: dict | None = None) -> dict:
    h = headers() if data is None else {"User-Agent": UA, "Content-Type": "application/json"}
    request = urllib.request.Request(url, headers=h, data=None if data is None else json.dumps(data).encode("utf-8"))
    with urllib.request.urlopen(request, timeout=45) as response:
        raw = response.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError("oversized JSON")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("invalid JSON")
    return result


def bridge(url: str, secret: str, **payload) -> dict:
    result = json_request(url, {"secret": secret, **payload})
    if result.get("ok") is not True:
        raise ValueError("bridge rejected request")
    return result


def source_metadata() -> tuple[str, str, dict[str, int]]:
    data = json_request(BASE + "/commits/main")
    sha = data["sha"]
    source_at = data["commit"]["committer"]["date"]
    tree_sha = data["commit"]["tree"]["sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or not re.fullmatch(r"[a-f0-9]{40}", tree_sha):
        raise ValueError("invalid source version")
    stamp = dt.datetime.fromisoformat(source_at.replace("Z", "+00:00"))
    age = (dt.datetime.now(dt.timezone.utc) - stamp).total_seconds()
    if age > MAX_SOURCE_AGE or age < -600:
        raise ValueError("source stale")
    # Fetch a tree pinned to the *same* commit. No reliance on mutable main files.
    tree = json_request(BASE + "/git/trees/" + tree_sha)
    if tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
        raise ValueError("incomplete source tree")
    files = {}
    for item in tree["tree"]:
        name = item.get("path", "")
        if item.get("type") == "blob" and DOMAIN_FILE.fullmatch(name):
            size = item.get("size")
            if type(size) is not int or size < 0 or size > MAX_FILE_BYTES:
                raise ValueError("invalid shard size")
            files[name] = size
    if not any(n.startswith("domains") for n in files):
        raise ValueError("missing domain list")
    if not 1_000_000 < sum(files.values()) <= MAX_ARCHIVE_BYTES:
        raise ValueError("invalid snapshot size")
    return sha, source_at, files


def parents(domain: str) -> set[bytes]:
    labels = domain.split(".")
    return {".".join(labels[i:]).encode("ascii") for i in range(1, len(labels) - 1)}


def scan_archive(stream: BinaryIO, files: dict[str, int], domains: list[str], minimum_lines: int = MIN_LINES) -> dict[str, str]:
    exact = {d.encode("ascii"): d for d in domains}
    parent_set = {d: parents(d) for d in domains}
    parent_targets = set().union(*parent_set.values()) if parent_set else set()
    targets = set(exact) | parent_targets
    hits: set[bytes] = set()
    seen: set[str] = set()
    lines = 0
    # Streaming: never extract archive paths to disk, never load the full list.
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if len(parts) != 2 or parts[1] not in files:
                continue
            name = parts[1]
            if not member.isfile() or name in seen or member.size != files[name]:
                raise ValueError("archive mismatch")
            f = archive.extractfile(member)
            if f is None:
                raise ValueError("missing shard data")
            with f:
                for line in f:
                    lines += 1
                    val = line.strip().lower().rstrip(b".")
                    if val in targets:
                        hits.add(val)
            seen.add(name)
    if seen != set(files) or lines < minimum_lines:
        raise ValueError("incomplete archive")
    return {
        d: "BLOCKED" if d.encode("ascii") in hits else "PARENT" if ps & hits else "CLEAR"
        for d, ps in parent_set.items()
    }


def main() -> int:
    url = os.environ.get("NM_WEBAPP_URL", "").strip()
    secret = os.environ.get("NM_BRIDGE_SECRET", "").strip()
    if not re.fullmatch(r"https://script\.google\.com/macros/s/[A-Za-z0-9_-]+/exec", url) or not re.fullmatch(r"[a-f0-9]{64}", secret):
        print("Set NM_WEBAPP_URL and NM_BRIDGE_SECRET in GitHub Actions Secrets.", file=sys.stderr)
        return 1
    revision = None
    try:
        watch = bridge(url, secret, action="watchlist")
        domains = watch.get("domains")
        revision = watch.get("revision")
        if not isinstance(domains, list) or len(domains) > MAX_DOMAINS or any(not isinstance(d, str) or not DOMAIN.fullmatch(d) for d in domains):
            raise ValueError("invalid watchlist")
        if domains != sorted(set(domains)) or revision != "|".join(domains):
            raise ValueError("invalid revision")
        if not domains:
            print("No monitored domains. Nothing to scan.")
            return 0
        sha, stamp, files = source_metadata()
        if watch.get("previous_sha") == sha and watch.get("previous_revision") == revision:
            bridge(url, secret, action="heartbeat", revision=revision, source_sha=sha, source_at=stamp)
            print(f"Snapshot unchanged; reused verified results for {len(domains)} domains.")
            return 0
        # Public snapshot archive, at most once when source revision or watchlist changed.
        # Do not query the archived public Skiddle API or any arbitrary target site.
        req = urllib.request.Request(BASE + "/tarball/" + sha, headers=headers())
        with urllib.request.urlopen(req, timeout=90) as response:
            result = scan_archive(response, files, domains)
        bridge(url, secret, action="publish", revision=revision, source_sha=sha, source_at=stamp, results=result)
        print(f"Snapshot processed and published for {len(domains)} domains.")
        return 0
    except Exception:
        # Don't log exception contents; URLs or responses may contain private values.
        print("V2 synchronization failed: check source availability, freshness, quota, or bridge config.", file=sys.stderr)
        if revision is not None:
            try:
                bridge(url, secret, action="failure", revision=revision)
            except Exception:
                pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
