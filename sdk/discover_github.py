#!/usr/bin/env python3
"""Find unverified public GitHub module candidates for a registry maintainer."""

import argparse
import http.client
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time
from urllib.parse import urlencode

if __name__ == "__main__":
    sys.dont_write_bytecode = True

from pack_release import MAX_PACKAGE

TOPIC = "stratum-modules"
HOST = "api.github.com"
MAX_REPOSITORIES = 20
MAX_ASSETS = 100
MAX_RESPONSE = 1024 * 1024
MAX_TOTAL_SECONDS = 45
REQUEST_TIMEOUT = 5
OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
REPOSITORY = r"[A-Za-z0-9_.-]{1,100}"
FULL_NAME = re.compile(f"{OWNER}/{REPOSITORY}")
REPOSITORY_PATH = re.compile(f"/repos/({OWNER}/{REPOSITORY})")
RELEASE_PATH = re.compile(f"/repos/({OWNER}/{REPOSITORY})/releases/latest")
ASSET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.stratummod")
SHA256 = re.compile(r"sha256:([0-9a-f]{64})")


class DiscoveryError(ValueError):
    """Discovery could not produce a reliable candidate list."""


def require(condition, message):
    if not condition:
        raise DiscoveryError(message)


def positive_id(value):
    return type(value) is int and 0 < value <= (1 << 53) - 1


def valid_repository_name(name):
    return (isinstance(name, str) and FULL_NAME.fullmatch(name)
            and name.split("/")[1] not in {".", ".."})


def unique_object(pairs):
    output = {}
    for key, value in pairs:
        require(key not in output, "duplicate JSON field")
        output[key] = value
    return output


def decode_json(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise DiscoveryError("invalid GitHub JSON response") from None


class GitHubAPI:
    """Fixed public HTTPS origin, no redirects, credentials or payload downloads."""

    def __init__(self):
        self.deadline = time.monotonic() + MAX_TOTAL_SECONDS

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "GitHub discovery time budget exceeded")
        return min(REQUEST_TIMEOUT, remaining)

    def __call__(self, path, *, allow_missing=False):
        release = RELEASE_PATH.fullmatch(path)
        repository = REPOSITORY_PATH.fullmatch(path)
        search = path.startswith("/search/repositories?") and not allow_missing
        require((search or (release and valid_repository_name(release.group(1)))
                 or (repository and not allow_missing
                     and valid_repository_name(repository.group(1))))
                and all(32 < ord(char) < 127 for char in path),
                "invalid GitHub discovery API path")
        connection = http.client.HTTPSConnection(
            HOST, timeout=self.remaining(), context=ssl.create_default_context())
        try:
            connection.request("GET", path, headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Stratum-module-discovery/1",
            })
            response = connection.getresponse()
            self.remaining()
            if response.status == 404 and allow_missing and release:
                return None
            require(response.status == 200, f"GitHub HTTP {response.status}")
            length = response.getheader("Content-Length")
            if length is not None:
                require(re.fullmatch(r"[0-9]{1,10}", length) is not None
                        and int(length) <= MAX_RESPONSE,
                        "GitHub response exceeds size limit")
            chunks = bytearray()
            while True:
                self.remaining()
                chunk = response.read1(min(65536, MAX_RESPONSE + 1 - len(chunks)))
                self.remaining()
                if not chunk:
                    break
                chunks.extend(chunk)
                require(len(chunks) <= MAX_RESPONSE, "GitHub response exceeds size limit")
            if length is not None:
                require(len(chunks) == int(length), "truncated GitHub response")
            result = decode_json(chunks)
            self.remaining()
            return result
        except (OSError, http.client.HTTPException):
            raise DiscoveryError("GitHub HTTPS request failed or timed out") from None
        finally:
            connection.close()


def search_path(limit):
    return "/search/repositories?" + urlencode({
        "q": f"topic:{TOPIC} is:public archived:false",
        "sort": "updated", "order": "desc", "per_page": limit, "page": 1,
    })


def repository_visibility(item):
    require(isinstance(item, dict) and valid_repository_name(item.get("full_name")),
            "invalid repository identity in GitHub response")
    flags = ("private", "archived", "fork", "disabled")
    require(all(type(item.get(flag)) is bool for flag in flags)
            and isinstance(item.get("topics"), list)
            and all(isinstance(topic, str) for topic in item["topics"]),
            "invalid repository visibility or topics")
    return not any(item[flag] for flag in flags) and TOPIC in item["topics"]


def parse_search(data, limit):
    require(isinstance(data, dict), "invalid GitHub repository search response")
    items = data.get("items")
    total = data.get("total_count")
    incomplete = data.get("incomplete_results")
    require(type(total) is int and total >= 0 and type(incomplete) is bool
            and isinstance(items, list) and len(items) <= min(limit, total),
            "invalid or oversized GitHub repository search response")
    accepted, seen = [], set()
    for item in items:
        visible = repository_visibility(item)
        name = item["full_name"]
        require(name.lower() not in seen, "duplicate repository in GitHub search")
        seen.add(name.lower())
        if visible:
            accepted.append(name)
    return accepted, len(items) - len(accepted), total, incomplete or total > len(items)


def parse_release(data, name):
    result = {
        "repository": name,
        "repository_url": f"https://github.com/{name}",
        "release": None,
        "assets": [],
        "excluded_assets": 0,
        "status": "no_stable_release",
    }
    if data is None:
        return result
    require(isinstance(data, dict) and positive_id(data.get("id"))
            and data.get("draft") is False and data.get("prerelease") is False,
            "invalid or non-stable GitHub release")
    tag = data.get("tag_name")
    require(isinstance(tag, str) and 0 < len(tag) <= 128
            and tag == tag.strip() and all(c.isprintable() for c in tag)
            and len(tag.encode("utf-8")) <= 128,
            "invalid GitHub release tag")
    assets = data.get("assets")
    require(isinstance(assets, list) and len(assets) <= MAX_ASSETS,
            "invalid or oversized GitHub asset list")
    result["release"] = {"id": data["id"], "tag": tag}
    seen_ids, seen_names = set(), set()
    for asset in assets:
        require(isinstance(asset, dict), "invalid GitHub asset")
        filename = asset.get("name")
        if (not isinstance(filename, str) or not ASSET_NAME.fullmatch(filename)
                or asset.get("state") != "uploaded"):
            continue
        size = asset.get("size")
        require(type(size) is int and size >= 0, "invalid GitHub asset size")
        if not 0 < size <= MAX_PACKAGE:
            continue
        aid = asset.get("id")
        require(positive_id(aid) and aid not in seen_ids and filename not in seen_names,
                "invalid or duplicate GitHub package asset")
        seen_ids.add(aid)
        seen_names.add(filename)
        digest = asset.get("digest")
        match = SHA256.fullmatch(digest) if isinstance(digest, str) else None
        require(digest is None or match, "invalid GitHub asset digest")
        result["assets"].append({
            "id": aid, "name": filename, "size": size,
            "github_sha256": match.group(1) if match else None,
            "verification": "unverified",
        })
    result["excluded_assets"] = len(assets) - len(result["assets"])
    result["status"] = "candidates" if result["assets"] else "no_package_assets"
    result["assets"].sort(key=lambda asset: (asset["name"], asset["id"]))
    return result


def discover(request, limit=10):
    """Return one bounded search page; no trust, package fetch or mutation."""
    require(type(limit) is int and 1 <= limit <= MAX_REPOSITORIES,
            f"repository limit must be 1–{MAX_REPOSITORIES}")
    names, excluded, total, incomplete = parse_search(request(search_path(limit)), limit)
    rows = [
        parse_release(request(f"/repos/{name}/releases/latest", allow_missing=True), name)
        for name in names
    ]
    return {
        "schema": 1,
        "source": "github-public-topic",
        "topic": TOPIC,
        "verification": "unverified",
        "total_matching_repositories": total,
        "incomplete": incomplete,
        "excluded_repositories": excluded,
        "repositories": rows,
    }


def discover_repository(request, repository):
    """Inspect a single explicitly named public repository without search ranking."""
    require(valid_repository_name(repository), "invalid repository identity")
    data = request(f"/repos/{repository}")
    require(repository_visibility(data),
            f"repository must be public, active, non-fork and tagged {TOPIC}")
    name = data["full_name"]
    require(name.lower() == repository.lower(), "repository identity changed")
    row = parse_release(request(f"/repos/{name}/releases/latest", allow_missing=True), name)
    return {
        "schema": 1,
        "source": "github-public-topic",
        "scope": "repository",
        "topic": TOPIC,
        "verification": "unverified",
        "total_matching_repositories": 1,
        "incomplete": False,
        "excluded_repositories": 0,
        "repositories": [row],
    }


def run_bounded(limit, *, repository=None, timeout=MAX_TOTAL_SECONDS):
    """Enforce an outer command deadline, even during DNS or HTTP header reads.

    Socket timeouts only bound individual blocking operations. A disposable
    worker adds a wall-clock limit for the entire read-only discovery, without
    accepting stdout until the worker exits successfully.
    """
    require(type(limit) is int and 1 <= limit <= MAX_REPOSITORIES,
            f"repository limit must be 1–{MAX_REPOSITORIES}")
    require(repository is None or valid_repository_name(repository), "invalid repository identity")
    selection = ["--limit", str(limit)] if repository is None else ["--repository", repository]
    command = [sys.executable, str(Path(__file__).resolve()), *selection, "--worker"]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise DiscoveryError("GitHub discovery time budget exceeded") from None
    except OSError:
        raise DiscoveryError("cannot start GitHub discovery worker") from None
    if result.returncode:
        # A controlled worker failure has one short diagnostic; do not forward
        # a traceback or partial output from a crashed process.
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        if len(detail) <= 512 and detail.startswith("Discovery worker: ") and detail.isprintable():
            raise DiscoveryError(detail.removeprefix("Discovery worker: "))
        raise DiscoveryError("GitHub discovery worker failed")
    return decode_json(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--limit", type=int, default=10,
                           help=f"maximum repository search results (1–{MAX_REPOSITORIES})")
    selection.add_argument("--repository", metavar="OWNER/REPO",
                           help="inspect one explicit public repository with the required topic")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.worker:
            api = GitHubAPI()
            result = (discover(api, args.limit) if args.repository is None
                      else discover_repository(api, args.repository))
        else:
            result = run_bounded(args.limit, repository=args.repository)
    except DiscoveryError as error:
        parser.exit(1, f"Discovery worker: {error}\n" if args.worker else f"Discovery failed: {error}\n")
    print(json.dumps(result, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
