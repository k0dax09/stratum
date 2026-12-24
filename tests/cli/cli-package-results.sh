#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
ctl="${STRATUM_TEST_CLI:-$root/core/bin/stratumctl}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin"
for bin in bash cat env jq; do ln -s "$(command -v "$bin")" "$work/bin/$bin"; done
export STRATUM_CORE_URL=http://127.0.0.1:8092
export STRATUM_CORE_TOKEN
printf -v STRATUM_CORE_TOKEN '%064d' 0
export EXPECT_URL="$STRATUM_CORE_URL/v1/tasks?group=classroom&after=7"
export FIXTURE="$work/tasks.json"
cat >"$work/bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
IFS= read -r header
[[ $header == "Authorization: Bearer $(printf '%064d' 0)" ]] || exit 98
if IFS= read -r extra; then exit 98; fi
[[ ${!#} == "$EXPECT_URL" ]] || exit 99
cat "$FIXTURE"
MOCK
chmod +x "$work/bin/curl"
cat >"$FIXTURE" <<'JSON'
[
 {"id":8,"device":"pc-01","action":{"type":"package_list_check"},"status":"applied","detail":"[{\"package\":\"bash\",\"installed\":true,\"version\":\"5.2-alt1\"},{\"package\":\"demo\",\"installed\":false,\"version\":null}]"},
 {"id":9,"device":"pc-02","action":{"type":"package_list_check"},"status":"queued","detail":null},
 {"id":10,"device":"pc-03","action":{"type":"package_list_install"},"status":"failed","detail":"package.install is not granted"},
 {"id":11,"device":"pc-04","action":{"type":"inventory"},"status":"applied","detail":"do not show"},
 {"id":12,"device":"pc-05","action":{"type":"package_list_install"},"status":"failed","detail":"[{\"package\":\"demo\",\"error\":\"no candidate\"}]"},
 {"id":13,"device":"pc-06","action":{"type":"package_check"},"status":"applied","detail":"{\"package\":\"jq\",\"installed\":true,\"version\":\"1.7\"}"},
 {"id":14,"device":"pc-07","action":{"type":"package_list_install"},"status":"applied","detail":"[{\"package\":\"jq\",\"installed\":true,\"version\":\"1.7\"}]"}
]
JSON
result=$(PATH="$work/bin" "$ctl" package-results classroom 7)
grep -Fq $'8\tpc-01\tpackage_list_check\tapplied\tbash\tустановлен\t5.2-alt1' <<<"$result"
grep -Fq $'8\tpc-01\tpackage_list_check\tapplied\tdemo\tне установлен\t-' <<<"$result"
grep -Fq $'9\tpc-02\tpackage_list_check\tqueued\t-\tожидание\t-' <<<"$result"
grep -Fq 'package.install is not granted' <<<"$result"
grep -Fq 'no candidate' <<<"$result"
grep -Fq $'13\tpc-06\tpackage_check\tapplied\tjq\tустановлен\t1.7' <<<"$result"
grep -Fq $'14\tpc-07\tpackage_list_install\tapplied\tjq\tустановлен\t1.7' <<<"$result"
! grep -q 'pc-04' <<<"$result"
printf '[]' >"$FIXTURE"
[[ $(PATH="$work/bin" "$ctl" package-results classroom 7) == 'Нет пакетных заданий' ]]
printf '%s\n' 'PASS: installed, missing, waiting, errors, install result, and empty list'
