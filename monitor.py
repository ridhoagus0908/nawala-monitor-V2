"""Nawala V2: read versioned public blocklists and publish verified status only."""
from __future__ import annotations
import csv
import datetime as dt
import hashlib
from email.utils import parsedate_to_datetime
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from typing import BinaryIO

BASE = "https://api.github.com/repos/Skiddle-ID/blocklist"
CDN = "https://blocklist.skiddle.id"
UA = "NawalaMonitorV2-Personal/2.0"
DOMAIN_FILE = re.compile(r"^(?:domains(?:_\d+)?|situs_judi(?:_\d+)?)\.txt$")
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\Z")
MAX_DOMAINS = 12
MAX_SOURCE_AGE = 3 * 3600
MAX_ARCHIVE_BYTES = 800_000_000
MAX_FILE_BYTES = 100_000_000
MIN_LINES = 1_000_000


def headers():
    return {"User-Agent": UA, "Accept": "application/vnd.github+json"}


def json_request(url, data=None):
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


def bridge(url, secret, **payload):
    result = json_request(url, {"secret": secret, **payload})
    if result.get("ok") is not True:
        raise ValueError("bridge rejected request")
    return result


def validate_stamp(stamp):
    parsed = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    age = (dt.datetime.now(dt.timezone.utc) - parsed).total_seconds()
    if not -600 <= age <= MAX_SOURCE_AGE:
        raise ValueError("source stale")


def source_metadata():
    data = json_request(BASE + "/commits/main")
    sha = data["sha"]
    source_at = data["commit"]["committer"]["date"]
    tree_sha = data["commit"]["tree"]["sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or not re.fullmatch(r"[a-f0-9]{40}", tree_sha):
        raise ValueError("invalid source version")
    validate_stamp(source_at)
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


def cdn_metadata():
    data = json_request(CDN + "/blocklist/latest.json")
    version = data["version"]
    digest = data["sha256"]
    count = data["total_domains"]
    size = data["size_bytes"]
    stamp = parsedate_to_datetime(data["last_modified"]).astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    if not re.fullmatch(r"\d{8}-[a-f0-9]{16}", version) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid CDN version")
    if data["file"] != "blocklist/versions/" + version + ".csv.zst" or version.split("-")[1] != digest[:16]:
        raise ValueError("invalid CDN path")
    if type(count) is not int or not MIN_LINES <= count <= 50_000_000 or type(size) is not int or not 0 < size <= MAX_ARCHIVE_BYTES:
        raise ValueError("invalid CDN metadata")
    validate_stamp(stamp)
    return digest[:40], stamp, version, digest, count, size


def parents(domain):
    labels = domain.split(".")
    return {".".join(labels[i:]).encode("ascii") for i in range(1, len(labels) - 1)}


def targets_for(domains):
    parent_set = {d: parents(d) for d in domains}
    targets = {d.encode("ascii") for d in domains} | set().union(*parent_set.values())
    return parent_set, targets


def results_for(parent_set, hits):
    return {d: "BLOCKED" if d.encode("ascii") in hits else "PARENT" if ps & hits else "CLEAR" for d, ps in parent_set.items()}


def scan_archive(stream: BinaryIO, files, domains, minimum_lines=MIN_LINES):
    parent_set, targets = targets_for(domains)
    hits = set()
    seen = set()
    lines = 0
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
    return results_for(parent_set, hits)


def scan_cdn(version, digest, expected, expected_size, domains):
    zstd = shutil.which("zstd")
    if not zstd:
        raise ValueError("zstd unavailable")
    parent_set, targets = targets_for(domains)
    hits = set()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "snapshot.zst")
        hash_value = hashlib.sha256()
        total = 0
        req = urllib.request.Request(CDN + "/blocklist/versions/" + version + ".csv.zst", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=90) as response, open(path, "wb") as out:
            while chunk := response.read(1024 * 1024):
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    raise ValueError("oversized CDN snapshot")
                hash_value.update(chunk)
                out.write(chunk)
        if total != expected_size or hash_value.hexdigest() != digest:
            raise ValueError("CDN checksum mismatch")
        p = subprocess.Popen([zstd, "-dc", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        count = 0
        try:
            with io.TextIOWrapper(p.stdout, encoding="utf-8-sig", newline="") as stream:
                rows = csv.reader(stream, strict=True)
                first = next(rows)
                headings = [x.strip().lower() for x in first]
                columns = [i for i, x in enumerate(headings) if x in ("domain", "hostname", "host")]
                if len(columns) == 1:
                    column = columns[0]
                elif len(first) == 1 and DOMAIN.fullmatch(first[0].strip().lower().rstrip(".")):
                    column = 0
                    count = 1
                    val = first[0].strip().lower().rstrip(".").encode("ascii")
                    if val in targets:
                        hits.add(val)
                else:
                    raise ValueError("unrecognized CSV schema")
                width = len(first)
                for row in rows:
                    if len(row) != width or not row[column].strip():
                        raise ValueError("malformed CSV")
                    count += 1
                    if count > expected:
                        raise ValueError("unexpected row count")
                    host = row[column].strip().lower().rstrip(".")
                    val = host.encode("ascii") if host.isascii() else host.encode("idna")
                    if val in targets:
                        hits.add(val)
            if p.wait(timeout=30) != 0 or count != expected:
                raise ValueError("incomplete CDN snapshot")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
    return results_for(parent_set, hits)


def main():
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
        def unchanged(sha):
            return watch.get("previous_sha") == sha and watch.get("previous_revision") == revision
        def publish(sha, stamp, result=None):
            validate_stamp(stamp)
            payload = dict(revision=revision, source_sha=sha, source_at=stamp)
            if result is None:
                bridge(url, secret, action="heartbeat", **payload)
            else:
                bridge(url, secret, action="publish", results=result, **payload)
        try:
            sha, stamp, version, digest, count, size = cdn_metadata()
            result = None if unchanged(sha) else scan_cdn(version, digest, count, size, domains)
        except Exception as exc:
            # Log only fixed, non-sensitive stage names; never log URLs or domain lists.
            print("CDN snapshot unavailable or failed validation; trying GitHub mirror.", file=sys.stderr)
        else:
            publish(sha, stamp, result)
            print(f"CDN snapshot verified for {len(domains)} domains.")
            return 0
        sha, stamp, files = source_metadata()
        if unchanged(sha):
            publish(sha, stamp)
        else:
            req = urllib.request.Request(BASE + "/tarball/" + sha, headers=headers())
            with urllib.request.urlopen(req, timeout=90) as response:
                result = scan_archive(response, files, domains)
            publish(sha, stamp, result)
        print(f"GitHub mirror verified for {len(domains)} domains.")
        return 0
    except Exception:
        print("V2 synchronization failed: check source freshness, availability or bridge configuration.", file=sys.stderr)
        if revision is not None:
            try:
                bridge(url, secret, action="failure", revision=revision)
            except Exception:
                pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
