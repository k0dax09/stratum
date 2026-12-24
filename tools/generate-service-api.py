#!/usr/bin/env python3
"""Generate separate, experimental service operation OpenAPI contract."""
import argparse
import json
from pathlib import Path
from openapi_common import arr, query, enum, error, integer, json_response, nullable, obj, ref, resp, string

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/public/api/service-operations-draft.openapi.json"


def generate():
    hexid = string(pattern="^[0-9a-f]{32}$", **{"not": {"const": "0" * 32}})
    ident = string(pattern="^[a-zA-Z0-9_-]{1,64}$")
    obs = ref("ServiceObservation")
    issue = {"issued_at": integer(), "deadline": integer()}
    receipt_input = {"id": hexid, "epoch": hexid, **issue}
    receipt = ref("ServiceReceipt")
    command = ref("ServiceCommand")
    schemas = {
        "Error": obj({"error": string()}),
        "ServiceEpoch": obj({"epoch": hexid}),
        "ServiceClaim": obj({"epoch":hexid,"authorization_profile":{"const":"signed-v1"}},required=["epoch"]),
        "ServiceObservation": obj({"boot": hexid, "state": enum("active", "inactive"),
                                   "invocation": nullable(hexid),
                                   "changed": integer(1, 18446744073709551615)},
                                  allOf=[{"if":{"properties":{"state":{"const":"active"}}},
                                          "then":{"properties":{"invocation":hexid}}}]),
        "ServiceCommand": obj({"unit":{"const":"stratum-service-control-fixture.service"},
                               "verb":enum("start","stop","restart"), "before": obs},
                              allOf=[{"if":{"properties":{"verb":{"const":"restart"}}},
                                      "then":{"properties":{"before":{"properties":{"state":{"const":"active"}}}}}}]),
        "ServiceAdmission": obj({"id":hexid, "epoch":hexid,"device":ident,"group":ident,"command":command}),
        "ServiceAssignment": obj({**receipt_input, "device":ident, "group":ident, "command":command,
                                  "authorization":string(minLength=1,maxLength=768,pattern=r"^control-signed-v1\t[^\r\n]+\n$")},
                                 required=[*receipt_input,"device","group","command"]),
        "ServiceReport": {"oneOf":[
            obj({"outcome":{"const":"applied"}, "after":obs}),
            obj({"outcome":{"const":"denied"}, "reason":enum("policy_denied","stale_precondition","invalid_precondition")}),
            obj({"outcome":{"const":"uncertain"}})]},
        "ServiceReceiptInput": obj({**receipt_input, "report":ref("ServiceReport")}),
        "ServiceReceipt": {"oneOf":[
            obj({"kind":{"const":"agent"}, "report":ref("ServiceReport")}),
            obj({"kind":{"const":"fence"}, "reason":enum("epoch_closed","credential_inactive","lease_expired","clock_regressed")})]},
        "ServiceRecord": obj({"id":hexid,"epoch":hexid,"device":ident,"group":ident,
                                "command":command,"created_at":integer(),
                                "phase":enum("queued","issued","applied","denied","uncertain"),
                                "issue":nullable(obj(issue)),
                                "terminal":nullable(obj({"at":integer(),"receipt":receipt}))}),
    }
    fence_state=enum("issued_live","uncertain_fenced")
    fence_source=enum("service","rollout")
    fence_service=obj({"source":{"const":"service"},"id":hexid,"group":ident,"device":ident,
        "epoch":hexid,"unit":{"const":"stratum-service-control-fixture.service"},
        "verb":enum("start","stop","restart"),**issue,"terminal_at":nullable(integer()),
        "state":fence_state,"reason":enum("awaiting_receipt","epoch_closed","epoch_not_active",
            "clock_regressed","credential_inactive","lease_expired","agent_uncertain")})
    fence_rollout=obj({"source":{"const":"rollout"},"id":string(pattern="^[1-9][0-9]{0,18}$"),
        "group":ident,"device":ident,"rollout_id":ident,"stage":enum("test","pilot","production"),
        "attempt":integer(1),"lease_until":nullable(integer()),"state":fence_state,
        "reason":enum("awaiting_receipt","stopped_rollout")})
    cursor=string(minLength=1,maxLength=32,pattern="^([0-9a-f]{32}|[1-9][0-9]{0,18})$")
    schemas["ReconciliationPage"]=obj({"group":ident,"source":fence_source,
        "schema_version":integer(0,7),"supported":{"type":"boolean"},
        "observed_at":integer(),"items":arr({"oneOf":[fence_service,fence_rollout]},max_=50),
        "next_after":nullable(cursor)})
    responses = {
        "Unauthorized": {**error("Missing or invalid bearer credential."),
                         "headers":{"WWW-Authenticate":{"schema":{"const":"Bearer"}}}},
        "Forbidden": error("Wrong transport, role or device binding."),
        "BadRequest": error("Invalid ID or typed request.", text=True),
        "NotFound": error("Record not found."),
        "Conflict": error("Conflicting epoch, ID, precondition, receipt or permanent device fence."),
        "Unavailable": error("Explicit opt-in, schema v7 or epoch activation required."),
        "Internal": error("Storage failure."),
        "InvalidJson": {"description":"Invalid JSON schema.","content":{"text/plain":{"schema":string()}}},
        "BodyTooLarge": {"description":"Request body exceeds route size limit.","content":{"text/plain":{"schema":string()}}},
        "UnsupportedMedia": {"description":"Request must be application/json.","content":{"text/plain":{"schema":string()}}},
    }
    def operation(name, desc, result, *, body=None, role="admin", path=False, empty=False, no_body=False):
        errors = {"400":resp("BadRequest"),"401":resp("Unauthorized"),"403":resp("Forbidden"),
                  "404":resp("NotFound"),"409":resp("Conflict"),"500":resp("Internal"),"503":resp("Unavailable")}
        if body or no_body:
            errors["413"] = resp("BodyTooLarge")
        if body:
            errors.update({"415":resp("UnsupportedMedia"),"422":resp("InvalidJson")})
        success={"200":json_response("Exact current receipt or assignment.",ref(result))}
        if empty:
            success["204"]={"description":"Already issued or terminal; never send assignment twice."}
        out={"operationId":name,"description":desc,"x-stratum-role":role,
             "x-stratum-requires-https":True,"responses":{**success,**errors}}
        if path:
            out["parameters"]=[{"name":"id","in":"path","required":True,"schema":hexid}]
        if body:
            out["requestBody"]={"required":True,"content":{"application/json":{"schema":ref(body)}}}
        return out
    fences={"operationId":"listReconciliationFences",
        "description":"Read-only group-scoped index of issued unresolved service operations (v7) or stopped rollout task fences (v3-v7). No mutation or reconciliation. Unsupported source is explicit supported:false. Derived uncertainty has no terminal_at; pagination is a changing snapshot.",
        "x-stratum-role":"group-reader","x-stratum-requires-https":True,
        "parameters":[query("group",ident,True),query("source",fence_source,True),
                      query("device",ident),query("after",cursor)],
        "responses":{"200":json_response("Bounded read-only page.",ref("ReconciliationPage")),
                    "400":resp("BadRequest"),"401":resp("Unauthorized"),
                    "403":resp("Forbidden"),"500":resp("Internal")}}
    paths = {
        "/v1/reconciliation/fences":{"get":fences},
        "/v1/service-operations/epoch":{"post":operation("activateServiceEpoch",
            "No body. Explicit lab opt-in plus v7. Generates a fresh random epoch once per server process. Restart requires explicit activation, which fences prior live operations.","ServiceEpoch",no_body=True)},
        "/v1/service-operations":{"post":operation("admitServiceOperation",
            "Exact immutable lab request. Same binding replays current receipt. No ordinary task or host mutation.","ServiceRecord",body="ServiceAdmission")},
        "/v1/service-operations/{id}":{"get":operation("inspectServiceOperation",
            "Read and settle exact stored record; no credential digest returned.","ServiceRecord",path=True)},
        "/v1/agent/service-operations/{id}/claim":{"post":operation("claimServiceOperation",
            "Authenticated active own device and epoch. Assignment contains exact device/group. Signed profile 2 requires explicit signed-v1 authorization_profile and returns canonical Ed25519 authorization only after committed issuance; profile 1 requires the field omitted and omits proof. At most one assignment; 90 seconds DB-clock deadline. Lost response is not retried.","ServiceAssignment",body="ServiceClaim",role="agent",path=True,empty=True)},
        "/v1/agent/service-operations/receipt":{"post":operation("reportServiceOperation",
            "Exact current device, epoch, issuance interval and typed result. Duplicate only while valid; no release of uncertain fence.","ServiceRecord",body="ServiceReceiptInput",role="agent")},
    }
    return {"openapi":"3.1.0","info":{"title":"Stratum experimental lab service operations (draft)",
            "version":"0.1.0-draft","description":"Opt-in v7 HTTPS transport. Stock agent runs only an explicit numeric-loopback lab command with separate grant; no automatic dispatch, reconciliation or privilege deployment."},
            "servers":[{"url":"https://stratum.example:8092"}],"security":[{"bearerAuth":[]}],"paths":paths,
            "components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer","bearerFormat":"64 hex characters"}},
                          "responses":responses,"schemas":schemas}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    generated = json.dumps(generate(), indent=2, ensure_ascii=False) + "\n"
    if args.check:
        assert OUT.read_text() == generated, "service operations draft stale"
        print("PASS: generated service operations draft current")
    else:
        OUT.write_text(generated)
