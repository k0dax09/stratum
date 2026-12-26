#!/usr/bin/env bash
# Only archive staging is mocked; the actual locked binary is verified separately.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: standalone-agent-archive.sh /absolute/build.sh' >&2; exit 2; }
build=$(realpath -e -- "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
work=$(realpath -e -- "$work")
mkdir -p "$work/bin" "$work/target/release-compact" "$work/target/dist"
export STRATUM_TEST_REAL_CARGO="$(command -v cargo)"
cat > "$work/bin/cargo" <<'SH'
#!/bin/sh
if [ "$1" = metadata ]; then exec "$STRATUM_TEST_REAL_CARGO" "$@"; fi
test "$1" = build
for flag in " --profile release-compact " " --features agent-binary " " --bin stratum-agent "; do
  case " $* " in
    *"$flag"*) ;;
    *) echo "Unexpected agent build flags" >&2; exit 2;;
  esac
done
exit 0
SH
printf '#!/bin/sh\nexit 0\n' > "$work/target/release-compact/stratum-agent"
chmod 755 "$work/bin/cargo" "$work/target/release-compact/stratum-agent"
export PATH="$work/bin:$PATH" CARGO_TARGET_DIR="$work/target" SOURCE_DATE_EPOCH=1700000000
name="stratum-agent-linux-$(uname -m)"
out="$CARGO_TARGET_DIR/dist"
printf 'old standard archive\n' > "$out/stratum-linux-$(uname -m).tar.gz"
printf 'old standard checksum\n' > "$out/stratum-linux-$(uname -m).tar.gz.sha256"
(umask 077; bash "$build" --agent-only --offline)
cp "$out/$name.tar.gz" "$work/first.tar.gz"
(umask 022; bash "$build" --agent-only --offline)
cmp "$work/first.tar.gz" "$out/$name.tar.gz"
(cd "$out"; sha256sum -c "$name.tar.gz.sha256")
grep -Fx 'old standard archive' "$out/stratum-linux-$(uname -m).tar.gz"
grep -Fx 'old standard checksum' "$out/stratum-linux-$(uname -m).tar.gz.sha256"
tar -xzf "$out/$name.tar.gz" -C "$work"
package="$work/$name"
test -x "$package/stratum-agent"
test ! -e "$package/stratum-core"
test ! -e "$package/stratumctl"
test ! -e "$package/stratum-server.service"
test ! -e "$package/postgres"
test -x "$package/first-run-check.py"
python3 "$(dirname "$build")/../tools/dependency_inventory.py" --agent-only --verify "$package/THIRD-PARTY"
python3 - "$package" <<'PY'
import json,sys
from pathlib import Path
report=json.loads((Path(sys.argv[1])/"THIRD-PARTY/DEPENDENCIES.json").read_text())
assert report["features"]==["agent-binary"]
assert not any(p["name"]=="tokio-postgres" for p in report["packages"])
PY
mkdir "$work/staged"
DESTDIR="$work/staged" bash "$package/install.sh" agent --standalone-agent
cmp "$package/stratum-agent" "$work/staged/usr/local/bin/stratum-agent"
test ! -e "$work/staged/usr/local/bin/stratum-core"
grep -Fx 'ExecStart=/usr/local/bin/stratum-agent agent-run' "$work/staged/etc/systemd/system/stratum-agent.service"
# Never clobber a verified archive before building, including an invalid output kind.
cp "$out/$name.tar.gz.sha256" "$work/first.sha256"
if SOURCE_DATE_EPOCH=malformed bash "$build" --agent-only --offline; then exit 1; fi
cmp "$work/first.tar.gz" "$out/$name.tar.gz"
cmp "$work/first.sha256" "$out/$name.tar.gz.sha256"
echo 'PASS: distinct deterministic agent archive, agent-only notices and installation, ordinary archive preserved'
