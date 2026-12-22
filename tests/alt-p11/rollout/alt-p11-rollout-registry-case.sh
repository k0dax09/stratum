#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $1 == server && $EUID == 0 && $(cat /proc/1/comm) == systemd ]]
grep -Eq '^ALT_BRANCH_ID="?p11"?$' /etc/os-release
[[ $(findmnt -n -o SOURCE,FSTYPE / | xargs) == '/dev/vda ext4' ]]
trap 'printf "ROLLOUT_REGISTRY_FAIL=line-%s\n" "$LINENO" >&2' ERR
[[ $(ls /sys/class/net) == lo ]]
ip link set lo up
ip addr add 192.168.231.1/32 dev lo
install -m 0755 /opt/rollout-core /usr/local/bin/stratum-core
install -m 0755 /opt/rollout-cli /usr/local/bin/stratumctl
export STRATUM_CORE_URL=https://stratum-fleet.test:8092 STRATUM_CORE_CA_CERT=/etc/stratum/ca.pem
admin=$(sed -n 's/^STRATUM_CORE_ADMIN_TOKEN=//p' /etc/stratum/server.env)
export STRATUM_CORE_TOKEN="$admin"
tmp=$(mktemp -d /tmp/rollout-registry.XXXXXX);trap 'rm -rf "$tmp"' EXIT
api(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -fsS --max-time 4 -H @- "$STRATUM_CORE_URL$1" "${@:2}"; }
status(){ printf 'Authorization: Bearer %s\n' "$admin"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -o "$tmp/response" -w '%{http_code}' "$STRATUM_CORE_URL$1" "${@:2}"; }
ready(){ for _ in {1..100};do if api /v1/groups >/dev/null 2>&1;then return;fi;sleep .5;done;return 1; }
pg(){ runuser -u postgres -- psql -X --host=/run/stratum-pg --port=5432 --username=postgres --dbname=stratum -v ON_ERROR_STOP=1 "$@"; }
systemctl start stratum-server;ready
[[ $(status /v1/rollouts/new-plan) == 503 ]]
[[ $(status /v1/rollouts) == 503 ]]
api /v1/groups > "$tmp/groups.before"
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 1 ]]
# Active server blocks the explicit migration, with v1 unchanged.
if pg -qf /opt/registry-schema/rollout-schema-apply.sql >"$tmp/running.log" 2>&1;then exit 1;fi
grep -Fq 'stop Stratum before upgrading its schema' "$tmp/running.log"
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 1 ]]
systemctl stop stratum-server
pg -qf /opt/registry-schema/rollout-schema-apply.sql
pg -qf /opt/registry-schema/rollout-schema-apply.sql
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 2 ]]
systemctl start stratum-server;ready
api /v1/groups | diff -u "$tmp/groups.before" -
echo 'PASS: v1 ordinary API preserved; online upgrade refused; offline explicit v2 upgrade replay safe'
for stage in test pilot production;do
  group="registry-$stage";stratumctl group-create "$group" >/dev/null
  stratumctl packages-set "$group" fixture >/dev/null
  jq -nc --arg id "$stage-pc" --arg group "$group" --arg token "$(openssl rand -hex 32)" '{id:$id,group:$group,token:$token}' >"$tmp/agent.json"
  api /v1/devices -H 'Content-Type: application/json' --data-binary @"$tmp/agent.json" >/dev/null
  jq -r '.token' "$tmp/agent.json" > "$tmp/$stage.token"
done
jq -nc '{id:"registry-fixture",plan:{name:"fixture",from_version:"1.0-alt1",version:"2.0-alt1",test:{group:"registry-test",targets:[{device_id:"test-pc",snapshot_id:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},pilot:{group:"registry-pilot",targets:[{device_id:"pilot-pc",snapshot_id:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},production:{group:"registry-production",targets:[{device_id:"production-pc",snapshot_id:"cccccccccccccccccccccccccccccccc"}]}}}' > "$tmp/plan.json"
[[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/plan.json") == 201 ]]
cp "$tmp/response" "$tmp/created"
jq -e '.phase=="open" and .id=="registry-fixture"' "$tmp/created" >/dev/null
[[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/plan.json") == 200 ]]
diff -u "$tmp/created" "$tmp/response"
jq '.plan.version="3.0-alt1"' "$tmp/plan.json" > "$tmp/wrong"
[[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/wrong") == 409 ]]
api /v1/rollouts/registry-fixture/stop -H 'Content-Type: application/json' --data '{"reason":"fixture stop"}' > "$tmp/stopped"
jq -e '.phase=="stopped" and .reason=="fixture stop"' "$tmp/stopped" >/dev/null
systemctl restart stratum-server;ready
api /v1/rollouts/registry-fixture | diff -u "$tmp/stopped" -
api /v1/rollouts/registry-fixture/stop -H 'Content-Type: application/json' --data '{"reason":"must not replace"}' | diff -u "$tmp/stopped" -
for stage in test pilot production;do
  api "/v1/tasks?group=registry-$stage"|jq -e 'length==0' >/dev/null
  api "/v1/events?group=registry-$stage"|jq -e '[.[]|select(.event=="rollout.created" or .event=="rollout.stopped")]|length==2' >/dev/null
done
echo 'PASS: immutable rollout registration and permanent stop persisted across server restart; no tasks dispatched'
api /v1/rollouts | jq -e '.items|length==1 and .[0].id=="registry-fixture" and .[0].phase=="stopped" and .[0].package=="fixture"' >/dev/null
echo 'PASS: real server admin rollout list with stopped summary'
systemctl stop stratum-server
# Upgrade to v5 only with the server stopped; the current runtime role must
# still read the existing stopped plan and all previous ordinary APIs.
pg -qf /opt/registry-schema/rollout-stage-schema-apply.sql
pg -qf /opt/registry-schema/rollout-probe-schema-apply.sql
systemctl start stratum-server;ready
if pg -qf /opt/registry-schema/recovery-schema-apply.sql >"$tmp/running-v5.log" 2>&1;then exit 1;fi
grep -Fq 'stop Stratum before upgrading its schema' "$tmp/running-v5.log"
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 4 ]]
systemctl stop stratum-server
pg -qf /opt/registry-schema/recovery-schema-apply.sql
pg -qf /opt/registry-schema/recovery-schema-apply.sql
[[ $(pg -Atc 'SELECT max(version) FROM stratum_schema_migrations') == 5 ]]
[[ $(pg -Atc "SELECT has_table_privilege('stratum_app','recovery_proofs','SELECT,INSERT') AND NOT has_table_privilege('stratum_app','recovery_proofs','UPDATE,DELETE')") == t ]]
systemctl start stratum-server;ready
api /v1/rollouts/registry-fixture | diff -u "$tmp/stopped" -
api /v1/rollouts/registry-fixture/recovery | jq -e '.phase=="stopped" and (.tasks|length==0)' >/dev/null
[[ $(pg -Atc 'SELECT count(*) FROM recovery_proofs') == 0 ]]
for stage in test pilot production;do api "/v1/tasks?group=registry-$stage"|jq -e 'length==0' >/dev/null;done
echo 'PASS: explicit v5 recovery schema refuses online upgrade, accepts stopped migration and preserves stopped plan; runtime role append-only, no tasks or proof'
# Disposable lab signer only; the production provider key never lives on a server.
openssl genpkey -algorithm ED25519 -out "$tmp/provider-fixture.pem"
openssl pkey -in "$tmp/provider-fixture.pem" -pubout -outform DER -out "$tmp/provider-fixture.der"
key=$(python3 -c 'import pathlib,sys; data=pathlib.Path(sys.argv[1]).read_bytes(); assert len(data)==44 and data[:12]==bytes.fromhex("302a300506032b6570032100"); print(data[12:].hex())' "$tmp/provider-fixture.der")
other=$(printf 'cd%.0s' {1..32})
jq -nc --arg key "$key" '{public_key:$key}' >"$tmp/recovery-key"
jq -nc --arg key "$other" '{public_key:$key}' >"$tmp/other-key"
[[ $(status /v1/devices/test-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/recovery-key") == 201 ]]
cp "$tmp/response" "$tmp/registered-key"
[[ $(status /v1/devices/pilot-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/recovery-key") == 409 ]]
[[ $(status /v1/devices/test-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/other-key") == 409 ]]
systemctl restart stratum-server;ready
[[ $(status /v1/devices/test-pc/recovery-key -X PUT -H 'Content-Type: application/json' --data-binary @"$tmp/recovery-key") == 200 ]]
diff -u "$tmp/registered-key" "$tmp/response"
api /v1/rollouts/registry-fixture | diff -u "$tmp/stopped" -
[[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.key_registered'") == 1 ]]
[[ $(pg -Atc 'SELECT count(*) FROM recovery_challenges') == 0 ]]
[[ $(pg -Atc 'SELECT count(*) FROM recovery_proofs') == 0 ]]
for stage in test pilot production;do api "/v1/tasks?group=registry-$stage"|jq -e 'length==0' >/dev/null;done
echo 'PASS: recovery key admin registration, duplicate/rotation denied, persisted after restart, one audit and no task mutation'

# A separate disposable plan exercises real HTTP claim + stop. The test
# expires its lease explicitly in the fixture DB; no RPM is executed.
agent_status(){ printf 'Authorization: Bearer %s\n' "$(<"$tmp/test.token")"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -o "$tmp/agent-response" -w '%{http_code}' "$STRATUM_CORE_URL$1" "${@:2}"; }
jq '.id="challenge-fixture"' "$tmp/plan.json" > "$tmp/challenge-plan"
[[ $(status /v1/rollouts -H 'Content-Type: application/json' --data-binary @"$tmp/challenge-plan") == 201 ]]
[[ $(agent_status /v1/agent/claim -X POST) == 204 ]]
[[ $(status /v1/rollouts/challenge-fixture/stages/test/submit -H 'Content-Type: application/json' --data '{"approve":"test"}') == 201 ]]
[[ $(agent_status /v1/agent/claim -X POST) == 200 ]]
task=$(jq -er '.id' "$tmp/agent-response"); attempt=$(jq -er '.attempt' "$tmp/agent-response")
[[ $task =~ ^[0-9]+$ && $attempt =~ ^[0-9]+$ ]]
jq -nc --argjson id "$task" '{task_id:$id}' >"$tmp/challenge-body"
api /v1/rollouts/challenge-fixture/stop -H 'Content-Type: application/json' --data '{"reason":"fixture uncertain claim"}' >/dev/null
challenge_url=/v1/rollouts/challenge-fixture/recovery/challenges
[[ $(status "$challenge_url" -H 'Content-Type: application/json' --data-binary @"$tmp/challenge-body") == 409 ]]
pg -qc "UPDATE tasks SET lease_until=1 WHERE id=$task"
[[ $(agent_status /v1/agent/claim -X POST) == 204 ]]
[[ $(status "$challenge_url" -H 'Content-Type: application/json' --data-binary @"$tmp/challenge-body") == 201 ]]
cp "$tmp/response" "$tmp/issued-challenge"
jq -e --argjson task "$task" --argjson attempt "$attempt" '.rollout_id=="challenge-fixture" and .task_id==$task and .attempt==$attempt and .device=="test-pc" and .package=="fixture" and .from_version=="1.0-alt1" and .target_version=="2.0-alt1" and .snapshot_id=="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" and (.nonce|length)==64 and (.expires_at-.issued_at)==300' "$tmp/issued-challenge" >/dev/null
systemctl restart stratum-server;ready
[[ $(status "$challenge_url" -H 'Content-Type: application/json' --data-binary @"$tmp/challenge-body") == 200 ]]
diff -u "$tmp/issued-challenge" "$tmp/response"
api /v1/rollouts/challenge-fixture/recovery | jq -e '.phase=="stopped" and .tasks[0].disposition=="uncertain_fenced"' >/dev/null
[[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.challenge_issued'") == 1 ]]
[[ $(pg -Atc 'SELECT count(*) FROM recovery_proofs') == 0 ]]
[[ $(agent_status /v1/agent/claim -X POST) == 204 ]]
echo 'PASS: exact stopped challenge issued via HTTPS, live lease denied, restart returned same nonce and fence remained; no RPM executed'

# This phase deliberately signs a synthetic observation. Real restored Btrfs
# observation was independently verified in alt-p11-recovery-proof-qemu;
# a connected provider is still a separate acceptance gate.
python3 - "$tmp" <<'PYFIX'
import json,pathlib,subprocess,sys
p=pathlib.Path(sys.argv[1])
c=json.loads((p/"issued-challenge").read_text())
o={"provider":"btrfs-v1","package":c["package"],"version":c["from_version"],"rpm_verified":True,"fsid":"99"*16,"source_uuid":"11"*16,"snapshot_uuid":c["snapshot_id"],"snapshot_generation":18,"snapshot_change_transaction":13,"snapshot_creation_transaction":13,"snapshot_readonly":True,"restored_uuid":"33"*16,"restored_parent_uuid":c["snapshot_id"],"boot_id":"55"*16}
def sign(obs,path):
    message=p/"proof-message"
    message.write_bytes(b"STRATUM-RECOVERY-PROOF-V1\x00"+json.dumps([c,obs],separators=(",",":"),ensure_ascii=False).encode())
    sig=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",str(p/"provider-fixture.pem"),"-in",str(message)])
    assert len(sig)==64
    (p/path).write_text(json.dumps({"challenge":c,"observation":obs,"signature":sig.hex()}))
sign(o,"good-proof")
sign(dict(o,version=c["target_version"]),"wrong-version-proof")
PYFIX
proof_url=/v1/agent/recovery-proofs
[[ $(agent_status "$proof_url" -H 'Content-Type: application/json' --data-binary @"$tmp/wrong-version-proof") == 400 ]]
wrong_agent_status(){ printf 'Authorization: Bearer %s\n' "$(<"$tmp/pilot.token")"|curl -q --noproxy '*' --cacert "$STRATUM_CORE_CA_CERT" -sS --max-time 4 -H @- -o "$tmp/wrong-agent-response" -w '%{http_code}' "$STRATUM_CORE_URL$1" "${@:2}"; }
[[ $(wrong_agent_status "$proof_url" -H 'Content-Type: application/json' --data-binary @"$tmp/good-proof") == 403 ]]
[[ $(agent_status "$proof_url" -H 'Content-Type: application/json' --data-binary @"$tmp/good-proof") == 201 ]]
jq -e --argjson task "$task" '.task_id==$task and .fence_cleared==false' "$tmp/agent-response" >/dev/null
systemctl restart stratum-server;ready
[[ $(agent_status "$proof_url" -H 'Content-Type: application/json' --data-binary @"$tmp/good-proof") == 409 ]]
[[ $(pg -Atc 'SELECT count(*) FROM recovery_proofs') == 1 ]]
[[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.proof_verified'") == 1 ]]
api /v1/rollouts/challenge-fixture/recovery|jq -e '.tasks[0].disposition=="uncertain_fenced"' >/dev/null
[[ $(agent_status /v1/agent/claim -X POST) == 204 ]]
echo 'PASS: authenticated HTTPS recovery proof of synthetic observation signed by fixture key, wrong version and device denied, replay rejected after restart, fence remains'
proof_view="/v1/rollouts/challenge-fixture/recovery/proofs/$task"
api "$proof_view" | jq -e --argjson task "$task" '.receipt.task_id==$task and .receipt.fence_cleared==false and .device=="test-pc" and .restored_version=="1.0-alt1" and .disposition=="uncertain_fenced"' >/dev/null
[[ $(agent_status "$proof_view") == 403 ]]
echo 'PASS: admin read-only verified recovery proof view, agent denied'
stratumctl rollouts | jq -e '[.items[]|select(.id=="challenge-fixture" and .phase=="stopped")]|length==1' >/dev/null
stratumctl rollout challenge-fixture | jq -e '.phase=="stopped"' >/dev/null
stratumctl rollout-recovery challenge-fixture | jq -e '.tasks[0].disposition=="uncertain_fenced"' >/dev/null
stratumctl rollout-proof challenge-fixture "$task" | jq -e --argjson task "$task" '.receipt.task_id==$task and .receipt.fence_cleared==false and .restored_version=="1.0-alt1"' >/dev/null
if STRATUM_CORE_TOKEN="$(<"$tmp/test.token")" stratumctl rollout-proof challenge-fixture "$task" >"$tmp/cli-denied" 2>&1;then exit 1;fi
[[ $(pg -Atc 'SELECT count(*) FROM recovery_proofs') == 1 ]]
[[ $(pg -Atc "SELECT count(*) FROM events WHERE event='recovery.proof_verified'") == 1 ]]
echo 'PASS: stock stratumctl read-only rollout views over HTTPS, agent denied'
systemctl stop stratum-server
