#!/usr/bin/env bash
# Exercise packaging inputs only. A fixture binary replaces compilation, not
# the real release build; CI still performs the ordinary locked Rust build.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: reproducible-archive.sh /absolute/build.sh' >&2; exit 2; }
build=$(realpath -e -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/bin" "$work/target/release"
# Compile is mocked; dependency metadata still uses the real cached Cargo graph.
export STRATUM_TEST_REAL_CARGO="$(command -v cargo)"
cat > "$work/bin/cargo" <<'SH'
#!/bin/sh
if [ "$1" = metadata ]; then
  exec "$STRATUM_TEST_REAL_CARGO" "$@"
fi
exit 0
SH
printf '#!/bin/sh\nexit 0\n' > "$work/target/release/stratum-core"
chmod 755 "$work/bin/cargo" "$work/target/release/stratum-core"
export PATH="$work/bin:$PATH" CARGO_TARGET_DIR="$work/target" SOURCE_DATE_EPOCH=1700000000
archive="stratum-linux-$(uname -m).tar.gz"
(umask 077; bash "$build" --offline)
cp "$work/target/dist/$archive" "$work/first.tar.gz"
sleep 1
(umask 022; bash "$build" --offline)
(cd "$work/target/dist"; sha256sum -c "$archive.sha256")
if ! cmp "$work/first.tar.gz" "$work/target/dist/$archive"; then
  echo 'FAIL: identical staged content yielded different archive bytes' >&2; exit 1
fi
python3 - "$work/target/dist/$archive" "$(dirname "$build")/../tools/first-run-check.py" <<'PY'
import sys,tarfile
from pathlib import Path
with tarfile.open(sys.argv[1]) as archive:
    members=archive.getmembers()
    names=[member.name for member in members]
    assert names==sorted(names), names
    checker = [m for m in members if m.name.endswith("/first-run-check.py")]
    assert len(checker) == 1 and checker[0].isreg() and checker[0].mode == 0o755
    assert archive.extractfile(checker[0]).read() == Path(sys.argv[2]).read_bytes()
    source = Path(sys.argv[2]).resolve().parents[1] / "deploy/postgres"
    fresh = source / "fresh-schema.sql"
    deps = {"fresh-schema.sql", *(line.split()[1] for line in fresh.read_text().splitlines() if line.startswith("\\ir "))}
    assert len(deps) == 10
    deps.update({"compact-profile.conf", "compact-profile-check.sql"})
    for name in deps:
        matches = [m for m in members if m.name.endswith("/postgres/" + name)]
        assert len(matches) == 1 and matches[0].isreg() and matches[0].mode == 0o644, name
        assert archive.extractfile(matches[0]).read() == (source/name).read_bytes(), name

    assert all(member.mtime==1700000000 and member.uid==0 and member.gid==0 for member in members)
    for member in members:
        assert member.mode in (0o644,0o755), (member.name,member.mode)
print('PASS: deterministic archive bytes, sorted paths, normalized timestamp, owner and modes')
PY

# Exercise the actual RPM %install section against this exact archive, in a
# private buildroot. This catches missing payload files on non-ALT CI without
# invoking rpmbuild or pretending that its package/dependency checks ran.
mkdir "$work/rpm-source"
tar -xzf "$work/target/dist/$archive" -C "$work/rpm-source"
python3 - "$work" "$(dirname "$build")/rpm" "${archive%.tar.gz}" <<'PYRPM'
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

work, rpm = map(Path, sys.argv[1:3])
archive = work / "rpm-source" / sys.argv[3]
root = work / "rpm-root"
sources = work / "rpm-inputs"
root.mkdir()
sources.mkdir()
for name in ("stratum-prepare.sh", "stratum.sysusers"):
    shutil.copyfile(rpm / name, sources / name)
spec = (rpm / "stratum.spec").read_text()
body = spec.split("\n%install\n", 1)[1].split("\n%files\n", 1)[0]
files = spec.split("\n%files\n", 1)[1].split("\n%changelog", 1)[0]
assert "%{_datadir}/stratum" in files.splitlines()
macros = {
    "buildroot": str(root), "_bindir": "/usr/bin", "_sbindir": "/usr/sbin",
    "_prefix": "/usr", "_datadir": "/usr/share",
    "SOURCE1": str(sources / "stratum-prepare.sh"),
    "SOURCE2": str(sources / "stratum.sysusers"),
}
assert all(re.fullmatch(r"[A-Za-z0-9_./-]+", value) for value in macros.values())
body = re.sub(r"%\{([A-Za-z0-9_]+)\}", lambda m: macros[m.group(1)], body)
assert "%{" not in body
subprocess.run(["bash", "-euo", "pipefail", "-c", body], cwd=archive, check=True)
checker = root / "usr/share/stratum/first-run-check.py"
assert checker.is_file(), "RPM staging omitted the first-run checker"
assert checker.read_bytes() == (archive / "first-run-check.py").read_bytes()
assert checker.stat().st_mode & 0o777 == 0o644
fresh = archive / "postgres/fresh-schema.sql"
deps = {"fresh-schema.sql", *(line.split()[1] for line in fresh.read_text().splitlines() if line.startswith("\\ir "))}
assert len(deps) == 10
deps.update({"compact-profile.conf", "compact-profile-check.sql"})
for name in deps:
    staged = root / "usr/share/stratum/postgres" / name
    assert staged.read_bytes() == (archive / "postgres" / name).read_bytes(), name
    assert staged.stat().st_mode & 0o777 == 0o644

for role, profile in (("server", "postgres-alt"), ("agent", "agent-enroll")):
    config = work / (role + ".env")
    config.write_bytes((root / ("usr/share/stratum/" + role + ".env.example")).read_bytes())
    config.chmod(0o600)
    command = [sys.executable, str(checker), str(config), "--profile", profile]
    rejected = subprocess.run(command, capture_output=True, text=True)
    assert rejected.returncode == 2, rejected.stdout + rejected.stderr
    content = config.read_text()
    if role == "server":
        content = content.replace("STRATUM_CORE_ADMIN_TOKEN=\n", "STRATUM_CORE_ADMIN_TOKEN=" + "a"*64 + "\n")
        content = content.replace("STRATUM_CORE_PG_PASSWORD=\n", "STRATUM_CORE_PG_PASSWORD=" + "b"*64 + "\n")
    else:
        content = content.replace("https://stratum.example:8092", "https://lab.example:8092")
    config.write_text(content)
    accepted = subprocess.run(command, capture_output=True, text=True)
    assert accepted.returncode == 0, accepted.stdout + accepted.stderr
    assert json.loads(accepted.stdout) == {"status": "configuration_only", "profile": profile, "runtime_verified": False}
    assert "a"*64 not in accepted.stdout + accepted.stderr
    assert "b"*64 not in accepted.stdout + accepted.stderr
assert not (root / "etc/stratum").exists()
assert not (root / "var/lib").exists()
print("PASS: actual RPM install section stages the exact optional first-run checker; initial placeholders refused, configured profiles accepted")
PYRPM

# Reject malformed timestamps before overwriting the valid archive.
if SOURCE_DATE_EPOCH=not-a-timestamp bash "$build" --offline; then
  echo 'FAIL: malformed SOURCE_DATE_EPOCH accepted' >&2; exit 1
fi
cmp "$work/first.tar.gz" "$work/target/dist/$archive"
[[ $(stat -c %a "$work/target/dist/$archive") == 644 && $(stat -c %a "$work/target/dist/$archive.sha256") == 644 ]]

# The previous verified archive must survive errors before publication.
out="$work/target/dist"
final="$out/$archive"
sum="$final.sha256"
cp "$sum" "$work/first.sha256"
printf '#!/bin/sh\necho different-fixture\n' > "$work/target/release/stratum-core"
failures=0
fail_case() { printf 'FAIL: %s\n' "$1" >&2; ((failures+=1)); }
assert_pair() {
  cmp -s "$work/first.tar.gz" "$final" && cmp -s "$work/first.sha256" "$sum" ||
    fail_case "$1 changed the previous archive/checksum"
  [[ -z $(find "$out" -maxdepth 1 -name '.stratum-linux-*' -print -quit) ]] ||
    fail_case "$1 left a partial artifact"
}
restore_pair() {
  cp -- "$work/first.tar.gz" "$final"
  cp -- "$work/first.sha256" "$sum"
}
cat > "$work/bin/tar" <<'MOCK'
#!/bin/sh
printf 'partial tar output'
exit 42
MOCK
chmod 755 "$work/bin/tar"
if bash "$build" --offline; then fail_case 'failing tar accepted'; fi
rm -- "$work/bin/tar"
assert_pair 'tar failure'
restore_pair

cat > "$work/bin/sha256sum" <<'MOCK'
#!/bin/sh
exit 43
MOCK
chmod 755 "$work/bin/sha256sum"
if bash "$build" --offline; then fail_case 'failing checksum accepted'; fi
rm -- "$work/bin/sha256sum"
assert_pair 'checksum failure'
restore_pair

# A derived output link must not redirect bytes into an unrelated file or dir.
for link in "$final" "$sum"; do
  outside=$(mktemp "$work/outside.XXXXXXXX")
  printf 'untouched sentinel\n' > "$outside"
  cp "$outside" "$outside.original"
  rm -- "$link"
  ln -s "$outside" "$link"
  if bash "$build" --offline; then fail_case 'output file symlink accepted'; fi
  [[ -L $link ]] && cmp -s "$outside.original" "$outside" ||
    fail_case 'output file symlink or target modified'
  rm -- "$link"
  restore_pair
done
outside_dir=$(mktemp -d "$work/outside-dir.XXXXXXXX")
printf 'untouched sentinel\n' > "$outside_dir/marker"
mv -- "$out" "$work/real-dist"
ln -s "$outside_dir" "$out"
if bash "$build" --offline; then fail_case 'derived dist symlink accepted'; fi
[[ -L $out && $(find "$outside_dir" -mindepth 1 -maxdepth 1 | wc -l) == 1 ]] ||
  fail_case 'derived dist link or outside directory modified'
grep -Fx 'untouched sentinel' "$outside_dir/marker" >/dev/null || fail_case 'outside marker changed'
rm -- "$out"
mv -- "$work/real-dist" "$out"
assert_pair 'dist symlink refusal'
((failures == 0))
echo 'PASS: failed tar/checksum preserved previous bytes; derived symlinks rejected; no partial artifacts'
