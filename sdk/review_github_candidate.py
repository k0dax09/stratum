#!/usr/bin/env python3
"""Verify a manually downloaded GitHub candidate against an explicit registry allowlist."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

if __name__ == "__main__":
    sys.dont_write_bytecode = True

import build_registry
import discover_github
from stratum_module import read_regular

MAX_DISCOVERY = 2 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_sha(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def select_candidate(snapshot, repository, release_id, asset_id):
    """Select exactly one explicit candidate; the discovery file is not trusted."""
    require(discover_github.valid_repository_name(repository)
            and discover_github.positive_id(release_id)
            and discover_github.positive_id(asset_id), "invalid candidate identity")
    require(isinstance(snapshot, dict) and type(snapshot.get("schema")) is int
            and snapshot["schema"] == 1
            and snapshot.get("source") == "github-public-topic"
            and snapshot.get("topic") == discover_github.TOPIC
            and snapshot.get("verification") == "unverified",
            "invalid discovery snapshot")
    rows = snapshot.get("repositories")
    require(isinstance(rows, list) and len(rows) <= discover_github.MAX_REPOSITORIES
            and all(isinstance(row, dict) for row in rows), "invalid discovery repository list")
    selected = [row for row in rows if isinstance(row.get("repository"), str)
                and row["repository"].lower() == repository.lower()]
    require(len(selected) == 1 and selected[0]["repository"] == repository,
            "repository selection absent or ambiguous")
    row = selected[0]
    release = row.get("release")
    require(row.get("status") == "candidates" and isinstance(release, dict)
            and discover_github.positive_id(release.get("id"))
            and release["id"] == release_id, "release selection absent or changed")
    tag = release.get("tag")
    require(isinstance(tag, str) and 0 < len(tag) <= 128 and tag == tag.strip()
            and all(c.isprintable() for c in tag) and len(tag.encode("utf-8")) <= 128,
            "invalid release tag")
    assets = row.get("assets")
    require(isinstance(assets, list) and len(assets) <= discover_github.MAX_ASSETS
            and all(isinstance(asset, dict) for asset in assets), "invalid discovery asset list")
    matches = [asset for asset in assets if asset.get("id") == asset_id]
    require(len(matches) == 1, "asset selection absent or ambiguous")
    asset = matches[0]
    name, size = asset.get("name"), asset.get("size")
    require(discover_github.positive_id(asset.get("id"))
            and asset.get("verification") == "unverified"
            and isinstance(name, str) and discover_github.ASSET_NAME.fullmatch(name)
            and type(size) is int and 0 < size <= discover_github.MAX_PACKAGE
            and "github_sha256" in asset, "invalid discovery package asset")
    digest = asset["github_sha256"]
    require(digest is None or valid_sha(digest), "invalid candidate digest")
    return {"repository":repository, "release_id":release_id, "tag":tag,
            "asset_id":asset_id, "asset_name":name}, size, digest


def review(args):
    raw = read_regular(args.discovery, MAX_DISCOVERY)
    snapshot = discover_github.decode_json(raw)
    source, size, github_digest = select_candidate(
        snapshot, args.repository, args.release_id, args.asset_id)
    expected = args.expected_sha256
    require(expected is None or valid_sha(expected), "invalid expected SHA-256")
    require(expected is not None or github_digest is not None,
            "GitHub digest absent; independently supply --expected-sha256")
    require(expected is None or github_digest is None or expected == github_digest,
            "independent and GitHub digests disagree")
    pin = expected if expected is not None else github_digest

    # The existing builder owns native validation and publisher trust. It
    # captures the bytes once and checks the exact canonical signature.
    manifest = build_registry.load_manifest(args.registry_manifest)
    entry, captured = build_registry.package_entry(
        args.package, args.core_bin, manifest["publishers"])
    require(entry["package_size"] == size and entry["package_sha256"] == pin,
            "local package differs from selected asset size or SHA-256")
    # These values come from the verified package bytes, never the discovery file.
    metadata = json.loads(captured)["signed_release"]["release"]
    signed_metadata = {name:metadata[name] for name in ("schema", "protocol", "platform",
        "author", "license", "permissions", "size")}
    return {"schema":1, "status":"verified_not_published", "source":source,
            "release":entry, "signed_metadata":signed_metadata, "registry_id":manifest["registry_id"],
            "registry_sequence":manifest["sequence"]}


def catalog_toml(args, receipt):
    """Render a review pin, not a change to the local manifest."""
    root = args.registry_manifest.absolute().parent
    package = args.package.absolute()
    require(".." not in root.parts and ".." not in package.parts
            and package.is_relative_to(root),
            "catalog-toml requires a package under the registry manifest directory")
    relative = package.relative_to(root).as_posix()
    require(all(ord(c) >= 32 and ord(c) != 127 for c in relative),
            "catalog-toml package path must not contain control characters")
    # JSON's quoted Unicode string syntax is compatible with TOML basic
    # strings here; control characters were rejected above.
    relative.encode("utf-8")
    quoted = json.dumps(relative, ensure_ascii=False)
    digest = receipt["release"]["package_sha256"]
    return f'[[releases]]\npackage = {quoted}\npackage_sha256 = "{digest}"'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discovery", required=True, type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--release-id", required=True, type=int)
    parser.add_argument("--asset-id", required=True, type=int)
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--registry-manifest", required=True, type=Path,
                        help="existing catalog.toml with independently reviewed publisher keys")
    parser.add_argument("--format", choices=("json", "catalog-toml"), default="json",
                        help="JSON review receipt or explicit pinned catalog.toml entry")
    parser.add_argument("--expected-sha256", help="independently reviewed exact package hash")
    parser.add_argument("--core-bin", type=Path,
                        default=Path(os.environ.get("STRATUM_CORE_BIN", "stratum-core")))
    args = parser.parse_args()
    try:
        receipt = review(args)
        output = (catalog_toml(args, receipt) if args.format == "catalog-toml"
                  else json.dumps(receipt, ensure_ascii=True, indent=2))
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        parser.exit(1, f"review-github-candidate: {error}\n")
    print(output)


if __name__ == "__main__":
    main()
