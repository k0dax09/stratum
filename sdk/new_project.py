#!/usr/bin/env python3
"""Create a local Stratum module or automation-script starter, without signing."""
import argparse
import json
import os
from pathlib import Path
import shlex

import pack_release
import pack_script
from staging import write_project_files

SDK = Path(__file__).resolve().parent
MODULE_LANGUAGES = ("rust", "go", "python3")
SCRIPT_LANGUAGES = ("bash", "lua54")
SCHEMAS = ("ping", "package_assess", "read_report")
SOURCE_SUFFIX = {"python3": ".py", "bash": ".sh", "lua54": ".lua"}


def author_metadata(args):
    shared = dict(id=args.id, version_id=args.version, schema=args.schema,
                  publisher=args.publisher, author=args.author, license_id=args.license)
    manifest = dict(id=args.id, version=args.version, schema=args.schema,
                    publisher=args.publisher, author=args.author, license=args.license)
    if args.kind == "module":
        if args.language not in MODULE_LANGUAGES:
            raise ValueError("Bash/Lua are automation scripts, not installable modules")
        platform = "linux-x86_64-python3" if args.language == "python3" else "linux-x86_64-static"
        permissions = pack_release.validate_metadata(**shared, platform=platform,
                                                      permissions=args.permission)
        manifest["platform"] = platform
        if permissions:
            manifest["permissions"] = permissions
    else:
        if args.language not in SCRIPT_LANGUAGES:
            raise ValueError("automation scripts use Bash or Lua 5.4")
        if args.permission:
            raise ValueError("automation scripts do not request host capabilities")
        pack_script.validate_metadata(**shared, engine=args.language)
        manifest["engine"] = args.language
    return manifest


def quoted(value):
    # JSON string/array syntax for these validated values is also TOML syntax.
    return json.dumps(value, ensure_ascii=False)


def relative_sdk(output):
    path = os.path.relpath(SDK, output.parent.resolve() / output.name)
    if any(ord(char) < 32 or ord(char) == 127 for char in path):
        raise ValueError("SDK path must not contain control characters")
    return path


def starter_source(language, schema, module_id):
    example = {"ping": "probe", "package_assess": "package-assess", "read_report": "read-report"}[schema]
    if language == "rust":
        filename = "src/main.rs"
        template = SDK / "examples" / (example.replace("-", "_") + ".rs")
    elif language == "go":
        filename = "main.go"
        template = SDK / "go/cmd" / example / "main.go"
    else:
        suffix = SOURCE_SUFFIX[language]
        filename = "main" + suffix
        template = SDK / "examples/scripts" / (example + suffix)
    source = template.read_text(encoding="utf-8")
    if schema == "ping":
        source = source.replace("probe", module_id)
    elif schema == "read_report":
        source = source.replace("health-report", module_id)
    return filename, source


def build_instructions(language, sdk_path):
    if language == "rust":
        return (
            "cargo generate-lockfile --offline  # first build only\n"
            "RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --offline --release "
            "--target x86_64-unknown-linux-gnu",
            "target/x86_64-unknown-linux-gnu/release/stratum-authored-module",
        )
    if language == "go":
        return (
            "mkdir -p build\n"
            "CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "
            "go build -trimpath -buildvcs=false -o build/module .",
            "build/module",
        )
    artifact = "build/module" if language == "python3" else "build/script"
    helper = shlex.quote(sdk_path + "/build_script.py")
    return (
        f"mkdir -p build\npython3 {helper} --language {language} "
        f"--source main{SOURCE_SUFFIX[language]} --output {artifact}",
        artifact,
    )


def project_files(args, manifest, output):
    sdk_path = relative_sdk(output)
    filename, source = starter_source(args.language, args.schema, args.id)
    build, artifact = build_instructions(args.language, sdk_path)
    packer = shlex.quote(sdk_path + ("/pack_release.py" if args.kind == "module" else "/pack_script.py"))
    kind = "installable module" if args.kind == "module" else "automation script (not an installed module)"
    files = {
        "manifest.toml": "# Authoring metadata; the offline packer signs the artifact and JSON metadata.\n"
                         + "".join(f"{key} = {quoted(value)}\n" for key, value in manifest.items()),
        filename: source,
        "LICENSE-SDK": (SDK / "LICENSE").read_text(encoding="utf-8"),
        ".gitignore": "/build/\n/target/\n*.pem\n*.key\n.env\n__pycache__/\n",
        "README.md": f"""# {args.id}

Stratum {kind}; schema: `{args.schema}`.
The starter uses a local SDK dependency. Keep its relative location or update
the dependency when moving the directory. The source is from the Stratum
SDK examples (Apache-2.0; retain LICENSE-SDK). The manifest license is the
author's release metadata, not a generated license or a grant of additional rights.

## Build offline

Run from this directory with the required toolchain and dependencies already
available. No SDK runtime is required for static Rust/Go releases. The Python
module or Bash/Lua script requires the corresponding permitted runtime
on the destination agent. Use the build artifact only after review.

```sh
{build}
```

## Sign in a separate staging directory

Supply an existing private Ed25519 publisher key and an offline staging root
through PUBLISHER_KEY and STAGING_ROOT. Do not put private keys in this project,
commit them, or use a live server catalog as output.

```sh
python3 {packer} --manifest manifest.toml --artifact {artifact} \\
  --key "$PUBLISHER_KEY" --output "$STAGING_ROOT"
```

The packer verifies artifact shape and signs exact bytes. Signing does not
register or install anything, grant agent permissions, or prove sandbox execution.
""",
    }
    if args.language == "rust":
        files["Cargo.toml"] = (
            '[package]\nname = "stratum-authored-module"\nversion = "0.1.0"\n'
            'edition = "2021"\npublish = false\n\n[dependencies]\n'
            f'stratum-module-sdk = {{ path = {quoted(sdk_path)} }}\n\n[workspace]\n'
        )
    if args.language == "go":
        files["go.mod"] = (
            "module stratum.local/authored-module\n\ngo 1.20\n\n"
            "require stratum.local/module-sdk v0.0.0\n"
            f"replace stratum.local/module-sdk => {quoted(sdk_path + '/go')}\n"
        )
    return files


def write_new_project(output, files):
    # Validate and encode every file before touching the destination.
    write_project_files(output, {name: contents.encode("utf-8") for name, contents in files.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("module", "script"), required=True)
    parser.add_argument("--language", choices=MODULE_LANGUAGES + SCRIPT_LANGUAGES, required=True)
    parser.add_argument("--schema", choices=SCHEMAS, required=True)
    for name in ("id", "version", "publisher", "author", "license"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--permission", action="append", default=[],
                        help="read_report capability; repeat in sorted unique order")
    parser.add_argument("--output", type=Path, required=True, help="new directory, existing parent")
    args = parser.parse_args()
    try:
        manifest = author_metadata(args)
        files = project_files(args, manifest, args.output)
        write_new_project(args.output, files)
    except (ValueError, OSError) as error:
        parser.exit(1, f"new-project: {error}\n")
    print(json.dumps({"directory": str(args.output), "kind": args.kind,
                      "language": args.language, "schema": args.schema}))


if __name__ == "__main__":
    main()
