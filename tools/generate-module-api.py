#!/usr/bin/env python3
"""Generate the standalone managed API OpenAPI 3.1 contract.

Keep the small reusable schema definitions here; the published JSON is a
deterministic serialization. This tool does not start or deploy Stratum.
"""
import argparse
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
from openapi_common import arr, enum, error, integer, json_response, nullable, obj, param, query, ref, resp, scalar, string
schemas={}
schemas['Error']=obj({'error':string(minLength=1)})
schemas['Identifier']=string(pattern='^[A-Za-z0-9_-]{1,64}$')
schemas['ModuleId']={'allOf':[ref('Identifier'),{'not':{'enum':['os_release','os-release']}}]}
schemas['Version']=string(pattern='^[A-Za-z0-9](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9])?$',**{'not':{'pattern':'\\.\\.'}})
schemas['Digest']=string(pattern='^[0-9a-f]{64}$',**{'not':{'const':'0'*64}})
schemas['Signature']=string(pattern='^[0-9a-f]{128}$',description='Ed25519 signature hex, checked cryptographically by the server.')
schemas['Author']=string(minLength=1,maxLength=128,description='UTF-8 byte limit 128, no edge whitespace/control characters.')
schemas['Platform']=enum('linux-x86_64-static','linux-x86_64-python3')
schemas['Schema']=enum('ping','package_assess','read_report')
cap=enum('inventory.read','os_release.read','package.read','service.read')
schemas['Capability']=cap
schemas['PackageName']=string(pattern='^[A-Za-z0-9][A-Za-z0-9@._+-]{0,127}$')
schemas['RpmVersion']=string(pattern='^[A-Za-z0-9:._+~^-]{1,128}$')
schemas['ServiceName']=string(pattern='^[A-Za-z0-9][A-Za-z0-9_.@-]{0,119}\\.service$',**{'not':{'pattern':'\\.\\.'}},description='Explicit unit name only, no paths, glob or command-line options.')
schemas['Roster']=arr(ref('Identifier'),1,64,True)
sample_release={'id':'health-report','version':'4.0.0','protocol':1,'schema':'read_report','platform':'linux-x86_64-static','publisher':'lab','author':'Example author','license':'Apache-2.0','permissions':['inventory.read','service.read'],'size':1024,'sha256':'ab'*32}
common={'id':ref('ModuleId'),'version':ref('Version'),'publisher':ref('Identifier'),'author':ref('Author'),'license':ref('Version'),'sha256':ref('Digest')}
schemas['ModuleRelease']=obj({**common,'protocol':{'type':'integer','const':1},'schema':ref('Schema'),'platform':ref('Platform'),'permissions':arr(cap,0,4,True),'size':integer(1,8388608)},description='Canonical signed metadata; permissions must also be sorted and exactly match supported schema. Cryptographic and byte-size checks remain server/agent responsibilities. JSON Schema property order is not the signing encoding; use the SDK canonical release serializer.',examples=[sample_release],allOf=[
 {'if':{'properties':{'schema':{'const':'read_report'}},'required':['schema']},'then':{'properties':{'permissions':{'minItems':1}}},'else':{'properties':{'permissions':{'maxItems':0}}}},
 {'if':{'properties':{'platform':{'const':'linux-x86_64-static'}},'required':['platform']},'then':{'properties':{'size':{'minimum':64}}},'else':{'properties':{'size':{'maximum':1048576}}}}
])
schemas['SignedRelease']=obj({'release':ref('ModuleRelease'),'signature':ref('Signature')})
schemas['ReleaseList']=obj({'items':arr(ref('ModuleRelease'),0,64)},examples=[{'items':[sample_release]}])
schemas['ReleasePin']=obj({'version':ref('Version'),'sha256':ref('Digest')})
schemas['AdmissionRecord']=obj({'schema':{'type':'integer','const':1},'id':ref('ModuleId'),'version':ref('Version'),'publisher':ref('Identifier'),'sha256':ref('Digest'),'source':enum('local_cli','https_admin'),'admitted_at':integer(1)},examples=[{'schema':1,'id':'health-report','version':'4.0.0','publisher':'lab','sha256':'ab'*32,'source':'https_admin','admitted_at':123}])
schemas['AdmissionList']=obj({'items':arr(ref('AdmissionRecord'),0,64)})
schemas['ImportReceipt']=obj({'status':enum('imported','already_present'),'id':ref('ModuleId'),'version':ref('Version'),'publisher':ref('Identifier'),'sha256':ref('Digest'),'restart_required':{'type':'boolean','const':False}},examples=[{'status':'imported','id':'health-report','version':'4.0.0','publisher':'lab','sha256':'ab'*32,'restart_required':False}])
schemas['ImportRequest']=obj({'signed_release':ref('SignedRelease'),'artifact_base64':string(minLength=1,maxLength=11184812,contentEncoding='base64',description='Base64 of exact artifact bytes; body limited to 12 MiB, decoded sizes separately checked.')})
registry_entry={'id':ref('ModuleId'),'version':ref('Version'),'publisher':ref('Identifier'),'package_sha256':ref('Digest'),'package_size':integer(1,12582912),'artifact_sha256':ref('Digest')}
schemas['RegistryEntry']=obj({**registry_entry,'title':string(minLength=1,maxLength=128),'description':string(minLength=1,maxLength=512),'source_repo':string(format='uri',maxLength=512,pattern='^https://')},required=list(registry_entry),description='Discovery metadata signed by registry, not publisher. Source repository is informational; never fetched.')
registry_sequence=integer(1,9007199254740991)
schemas['RegistrySnapshot']=obj({'registry_id':ref('Identifier'),'sequence':nullable(registry_sequence),'generated_at':nullable(integer(1)),'expires_at':nullable(integer(1)),'status':enum('empty','fresh','expired'),'releases':arr(ref('RegistryEntry'),0,500)},examples=[{'registry_id':'example','sequence':None,'generated_at':None,'expires_at':None,'status':'empty','releases':[]}])
schemas['RegistrySelector']=obj({'sequence':registry_sequence,'id':ref('ModuleId'),'version':ref('Version'),'package_sha256':ref('Digest')})
schemas['RegistryImportPreview']=obj({'sequence':registry_sequence,'entry':ref('RegistryEntry'),'catalog_status':enum('absent','matching_identity_and_artifact','conflicting_identity_or_artifact'),'local_release':nullable(ref('ModuleRelease')),'publisher_policy':enum('identity_allowed','identity_not_allowed','revoked'),'historical_version_reserved':scalar('boolean'),'import_enabled':scalar('boolean'),'package_verification':{'type':'string','const':'not_checked'}},description='Advisory comparison with the loaded local catalog and publisher identity policy. Matching publisher and artifact hash is NOT exact package or signature verification, nor admission or installation. Historical reserved versions and revoked releases may still have local metadata; no future import guarantee.')
schemas['PolicyEvent']=obj({'revision':integer(1,128),'at':integer(1),'source':{'type':'string','const':'local_admin'},'reason':string(minLength=1,maxLength=256),'from_sha256':ref('Digest'),'to_sha256':ref('Digest')})
schemas['PolicyHistory']=obj({'revision':integer(0,128),'policy_sha256':ref('Digest'),'current_file_sha256':ref('Digest'),'items':arr(ref('PolicyEvent'),0,128)},examples=[{'revision':0,'policy_sha256':'ab'*32,'current_file_sha256':'cd'*32,'items':[]}],description='Loaded file policy snapshot. Not immutable against root.')
schemas['ClaimedRelease']=obj({'id':nullable(ref('ModuleId')),'version':nullable(ref('Version')),'sha256':nullable(ref('Digest'))},description='Syntax-checked unverified claims only; invalid fields are null.')
schemas['AdmissionErrorEvent']=obj({'sequence':integer(1,18446744073709551615),'received_at':integer(1,18446744073709551615),'kind':enum('rejected','conflict','unavailable','uncertain','internal'),'http_status':{'type':'integer','enum':[400,409,500,503]},'claimed':ref('ClaimedRelease')},allOf=[{'if':{'properties':{'kind':{'const':kind}}},'then':{'properties':{'http_status':{'const':status}}}} for kind,status in [('rejected',400),('conflict',409),('unavailable',503),('uncertain',503),('internal',500)]])
schemas['AdmissionErrorHistory']=obj({'schema':{'type':'integer','const':1},'sequence':integer(0,18446744073709551615),'dropped':integer(0,18446744073709551615),'items':arr(ref('AdmissionErrorEvent'),0,128)},examples=[{'schema':1,'sequence':1,'dropped':0,'items':[{'sequence':1,'received_at':123,'kind':'rejected','http_status':400,'claimed':{'id':'probe','version':'1.0.0','sha256':None}}]}],description='Optional server-local online import error history, last 128 records; dropped explicitly counts expired entries. Does not include authentication or JSON extraction failures, success retries, or local CLI imports.')
schemas['PolicyObservation']=obj({'id':ref('Identifier'),'last_seen_at':{**nullable(integer()),'description':'Persisted heartbeat; idle writes coalesced for up to 10 seconds, issued leases and accepted reports update exact time.'},'inventory_received_at':nullable(integer()),'status':enum('matches_server_policy','different_policy','server_policy_unavailable','legacy_single_key','not_configured','unavailable','not_reported','invalid_report'),'observed_policy_sha256':nullable(ref('Digest')),'observed_revision':nullable(integer(0,18446744073709551615))})
schemas['PolicyStatus']=obj({'group':ref('Identifier'),'server_policy_sha256':nullable(ref('Digest')),'items':arr(ref('PolicyObservation'))},examples=[{'group':'lab','server_policy_sha256':None,'items':[{'id':'pc','last_seen_at':None,'inventory_received_at':None,'status':'not_reported','observed_policy_sha256':None,'observed_revision':None}]}],description='Latest successful inventory receipt, not attestation or proof of current state.')
schemas['LatestModuleTask']=obj({'id':integer(1),'status':enum('queued','leased','applied','failed')})
schemas['ModuleObservation']=obj({'task_id':integer(1),'received_at':integer(),'source':nullable(enum('module_install','module_replace','module_remove','module_status')),'state':enum('installed','removed','missing','invalid_report'),'version':nullable(ref('Version')),'sha256':nullable(ref('Digest'))},description='Historical receipt received by the server; never current-state attestation.',allOf=[{'if':{'properties':{'state':{'enum':['installed','removed']}}},'then':{'properties':{'version':ref('Version'),'sha256':ref('Digest'),'source':enum('module_install','module_replace','module_remove','module_status')}},'else':{'properties':{'version':{'type':'null'},'sha256':{'type':'null'}}}}])
schemas['ModuleObservationDevice']=obj({'id':ref('Identifier'),'last_seen_at':{**nullable(integer()),'description':'Persisted heartbeat; idle writes coalesced for up to 10 seconds, issued leases and accepted reports update exact time.'},'latest_task':nullable(ref('LatestModuleTask')),'observation':nullable(ref('ModuleObservation'))})
schemas['ModuleObservationsResponse']=obj({'group':ref('Identifier'),'module':ref('ModuleId'),'items':arr(ref('ModuleObservationDevice'))},examples=[{'group':'lab','module':'probe','items':[{'id':'pc-a','last_seen_at':125,'latest_task':{'id':52,'status':'failed'},'observation':{'task_id':51,'received_at':123,'source':'module_status','state':'missing','version':None,'sha256':None}},{'id':'pc-b','last_seen_at':None,'latest_task':None,'observation':None}]}],description='Latest applied lifecycle receipt by audit order and latest assigned task by ID, separate so a newer unresolved action is visible.')


schemas['ModuleUpdateCandidate']=obj({'release':ref('ModuleRelease'),'permission_added':arr(cap,0,4,True),'permission_removed':arr(cap,0,4,True)})
schemas['ModuleUpdateCandidates']=obj({'group':ref('Identifier'),'module':ref('ModuleId'),'device':ref('Identifier'),'catalog_scope':{'type':'string','const':'local_verified_catalog_only'},'status':enum('unobserved','missing','removed','invalid_report','stale','current_release_unverified','publisher_mismatch','unsupported_version','candidates','no_comparable_later','no_later_local_release'),'last_seen_at':nullable(integer()),'latest_task':nullable(ref('LatestModuleTask')),'observation':nullable(ref('ModuleObservation')),'installed':nullable(ref('ModuleRelease')),'excluded_uncomparable':integer(0,64),'excluded_policy':integer(0,64),'candidates':arr(ref('ModuleUpdateCandidate'),0,64)},description='One device historical receipt and exact later stable versions of active local verified same-publisher releases; no current attestation, compatibility guarantee or automatic action. Receipt older than 300s or superseded is stale. Excluded counts mean no conclusion about newer external or incomparable versions.')

update_statuses=('unobserved','missing','removed','invalid_report','stale','current_release_unverified','publisher_mismatch','unsupported_version','candidates','no_comparable_later','no_later_local_release')
schemas['ModuleUpdateOverviewItem']=obj({'device':ref('Identifier'),'status':enum(*update_statuses),'last_seen_at':nullable(integer()),'latest_task':nullable(ref('LatestModuleTask')),'observation':nullable(ref('ModuleObservation')),'installed':nullable(ref('ModuleRelease')),'excluded_uncomparable':integer(0,64),'excluded_policy':integer(0,64),'candidate_count':integer(0,64),'highest_candidate':nullable(ref('ModuleUpdateCandidate'))},description='Highest numerically comparable active local candidate only; candidate_count counts all eligible later releases. Use the point endpoint for every candidate. No deployment or compatibility assertion.')
schemas['ModuleUpdateOverview']=obj({'group':ref('Identifier'),'module':ref('ModuleId'),'catalog_scope':{'type':'string','const':'local_verified_catalog_only'},'observed_at':integer(),'roster_limit':{'type':'integer','const':64},'counts':obj({status:integer(0,64) for status in update_statuses}),'items':arr(ref('ModuleUpdateOverviewItem'),0,64)},description='Complete group snapshot for at most 64 devices, sorted by device identifier. Counts include all statuses and sum to roster length. No partial result for larger groups; no lookup of external releases or queue changes.')

target={'group':ref('Identifier'),'id':ref('ModuleId'),'expected_devices':ref('Roster')}
pinned={**target,'version':ref('Version'),'sha256':ref('Digest')}
sample={'group':'lab','id':'health-report','expected_devices':['pc-a'],'version':'4.0.0','sha256':'ab'*32}
schemas['InstallRequest']=obj(pinned,examples=[sample])
schemas['ModuleInstallPreview']=obj({'group':ref('Identifier'),'expected_devices':ref('Roster'),'release':ref('ModuleRelease'),'status':{'type':'string','const':'checked_at_snapshot'},'required_local_grant':{'type':'string','const':'module.install'},'local_grants':{'type':'string','const':'not_checked'},'claim_capabilities':{'type':'string','const':'not_checked'}},description='Exact trusted catalog artifact and explicit complete roster passed current server inventory checks. No lease, local permission or future installation guarantee.')
schemas['ReplaceRequest']=obj({**pinned,'previous':ref('ReleasePin'),'restore':scalar('boolean')},examples=[{**sample,'previous':{'version':'3.0.0','sha256':'cd'*32},'restore':False}],description='Exact previous pin; restore=true is explicit restoration, not automatic rollback.')
schemas['RemoveRequest']=obj({**target,'previous':ref('ReleasePin')},examples=[{'group':'lab','id':'health-report','expected_devices':['pc-a'],'previous':{'version':'4.0.0','sha256':'ab'*32}}])
schemas['StatusRequest']=obj(target,examples=[{'group':'lab','id':'health-report','expected_devices':['pc-a']}])
schemas['PingInput']=obj({'kind':{'type':'string','const':'ping'}})
schemas['PackageAssessInput']=obj({'kind':{'type':'string','const':'package_assess'},'package':ref('PackageName'),'desired_version':ref('RpmVersion')})
schemas['ReadReportInput']=obj({'kind':{'type':'string','const':'read_report'},'inventory':scalar('boolean'),'os_release':scalar('boolean'),'packages':arr(ref('PackageName'),0,4,True),'services':arr(ref('ServiceName'),1,4,True)},required=['kind','inventory','os_release','packages'],anyOf=[
 {'properties':{'inventory':{'const':True}}},
 {'properties':{'os_release':{'const':True}}},
 {'properties':{'packages':{'minItems':1}}},
 {'required':['services']}
],examples=[{'kind':'read_report','inventory':False,'os_release':False,'packages':[],'services':['sshd.service']},{'kind':'read_report','inventory':True,'os_release':False,'packages':['bash']}],description='At least one observation; services omitted for legacy clients. Every requested capability must be declared and explicitly granted locally.')
schemas['ModuleInput']={'oneOf':[ref('PingInput'),ref('PackageAssessInput'),ref('ReadReportInput')]}
schemas['ScriptInput']={'oneOf':[ref('PingInput'),ref('PackageAssessInput')]}
schemas['InvokeRequest']=obj({**pinned,'input':ref('ModuleInput')},examples=[{**sample,'input':{'kind':'read_report','inventory':False,'os_release':False,'packages':[],'services':['sshd.service']}}])
schemas['ScriptRelease']=obj({**common,'engine':enum('bash','lua54'),'schema':enum('ping','package_assess'),'permissions':arr(string(),0,0),'size':integer(1,1048576)},examples=[{'id':'probe','version':'1.0.0','publisher':'lab','author':'Example author','license':'Apache-2.0','sha256':'ef'*32,'engine':'lua54','schema':'ping','permissions':[],'size':123}],description='Separate signed automation source; not an installed module and no module protocol field.')
schemas['ScriptList']=obj({'items':arr(ref('ScriptRelease'),0,64)})
schemas['RunScriptRequest']=obj({**pinned,'input':ref('ScriptInput')},examples=[{'group':'lab','id':'probe','expected_devices':['pc-a'],'version':'1.0.0','sha256':'ef'*32,'input':{'kind':'ping'}}])
schemas['Batch']=obj({'batch_id':integer(1),'task_ids':arr(integer(1),1,64,True)},examples=[{'batch_id':42,'task_ids':[51]}])
schemas['Task']=obj({'id':integer(1),'batch_id':integer(1),'device':ref('Identifier'),'action':{'type':'object','required':['type'],'properties':{'type':string()},'additionalProperties':True,'description':'All typed Stratum actions may appear; the module batch uses the managed action types.'},'status':enum('queued','leased','applied','failed'),'attempt':integer(),'lease_until':nullable(integer()),'detail':nullable(string())},examples=[{'id':51,'batch_id':42,'device':'pc-a','action':{'type':'module_status','id':'probe'},'status':'queued','attempt':0,'lease_until':None,'detail':None}])
schemas['TaskList']=arr(ref('Task'),0,200)
responses={
 'Unauthorized':{**error('Missing or invalid bearer credential.'),'headers':{'WWW-Authenticate':{'schema':{'type':'string','const':'Bearer'}}}},
 'Forbidden':error('Role, group scope or HTTPS transport denied.'),
 'BadRequest':error('Invalid filter, identifier, request, capability or idempotency key.',True),
 'NotFound':error('Record, group, exact release or current lease not found.'),
 'Conflict':error('Digest, expected roster, compatibility, idempotency or catalog admission conflict.'),
 'Unavailable':error('Required catalog, file policy or online import is not configured or temporarily unavailable.'),
 'Upstream':error('Registry HTTPS response failed transport or cryptographic verification.'),
 'Internal':error('Internal storage, catalog or verification error.'),
 'UnsupportedMedia':{'description':'JSON body must have application/json Content-Type.','content':{'text/plain':{'schema':string()}}},
 'InvalidJson':{'description':'JSON body could not be deserialized into the typed request.','content':{'text/plain':{'schema':string()}}},
 'BodyTooLarge':{'description':'Request body exceeded its route size limit.','content':{'text/plain':{'schema':string()}}},
 'BatchCreated':json_response('New batch and exact task IDs.',ref('Batch')),
 'BatchReplay':json_response('Idempotent replay; same exact batch and task IDs.',ref('Batch')),
 'Artifact':{'description':'Exact signed artifact bytes for an active agent lease. No cache.','headers':{'Cache-Control':{'schema':{'type':'string','const':'no-store'}}},'content':{'application/octet-stream':{'schema':{'type':'string','format':'binary'}}}},
}
parameters={
 'IdempotencyKey':{'name':'Idempotency-Key','in':'header','required':True,'schema':ref('Identifier'),'description':'Reuse same key only for same action, exact version, digest and group roster. Send exactly one field; repetition returns 400.'},
 'Group':query('group',ref('Identifier'),True,'Explicit device group.'),'Attempt':query('attempt',integer(1),True,'Exact current lease attempt.'),
 'TaskId':{'name':'task_id','in':'path','required':True,'schema':integer(1)}
}
def operation(id_,tag,role,desc,success,errors=(),parameters_=None,body=None,https=True):
    out={'operationId':id_,'tags':[tag],'description':desc,'x-stratum-role':role,'x-stratum-requires-https':https,
         'responses':{**success,'401':resp('Unauthorized'),'403':resp('Forbidden'),'500':resp('Internal'),**{str(code):resp(name) for code,name in errors}}}
    if parameters_:out['parameters']=parameters_
    if body:out['requestBody']={'required':True,'content':{'application/json':{'schema':ref(body)}}}
    return out
def get(id_,tag,role,desc,schema,errors=(),params=None,https=True):
    return {'get':operation(id_,tag,role,desc,{'200':json_response('OK.',ref(schema))},errors,params,https=https)}
def post(id_,tag,desc,body,unavailable=True):
    errors=[(400,'BadRequest'),(404,'NotFound'),(409,'Conflict'),(413,'BodyTooLarge'),(415,'UnsupportedMedia'),(422,'InvalidJson')]
    if unavailable:
        errors.append((503,'Unavailable'))
        desc += ' In bounded transfer mode the pre-dispatch artifact verification also uses a buffer slot; busy 503 before queue mutation means retry the same request/key.'
    return {'post':operation(id_,tag,'admin',desc,{'201':resp('BatchCreated'),'200':resp('BatchReplay')},errors,[param('IdempotencyKey')],body)}
paths={}
paths['/v1/modules']=get('searchModules','Modules','admin','Global active verified local catalog, sorted lexicographically by ID/version. Optional filters are AND; no automatic latest version, group, external lookup or revoked release. Unknown, repeated or invalid filters return 400.', 'ReleaseList',[(400,'BadRequest'),(503,'Unavailable')],[
 query('q',string(minLength=1,maxLength=128),False,'Case-insensitive substring of signed metadata; UTF-8 byte limit, no outer whitespace or controls.'),
 query('id',ref('Identifier')),query('version',ref('Version')),query('publisher',ref('Identifier')),query('schema',ref('Schema')),query('platform',ref('Platform')),query('capability',ref('Capability'))])
paths['/v1/modules/revoked']=get('listRevokedModules','Modules','admin','Verified explicitly revoked releases; excluded from active catalog.','ReleaseList',[(503,'Unavailable')])
paths['/v1/modules/admissions']=get('listModuleAdmissions','Modules','admin','Persistent admission receipts. Older releases without receipts are not backfilled.','AdmissionList',[(503,'Unavailable')])
paths['/v1/modules/admission-errors']=get('readModuleAdmissionErrors','Modules','admin','Optional durable bounded journal of authenticated enabled online import errors; claimed metadata is not verified release identity. No raw body or credentials. 503 if not configured or unavailable.','AdmissionErrorHistory',[(503,'Unavailable')])
paths['/v1/modules/trust-history']=get('readModuleTrustHistory','Trust','admin','Loaded root-owned file policy history, no key material. 503 without file policy.','PolicyHistory',[(503,'Unavailable')])
paths['/v1/modules/trust-status']=get('readModuleTrustStatus','Trust','group-reader','Admin or operator/viewer of the selected group. Latest successful inventory received, no attestation or policy write.','PolicyStatus',[(400,'BadRequest'),(404,'NotFound')],[param('Group')])
paths['/v1/modules/observations']=get('readModuleObservations','Results','group-reader','Last successful lifecycle receipt for one exact module and each device of the selected group, plus latest assigned lifecycle task. Historical observation only; no task creation or attestation.','ModuleObservationsResponse',[(400,'BadRequest'),(404,'NotFound')],[param('Group'),query('id',ref('ModuleId'),True,'Exact managed module identifier.')])
paths['/v1/modules/update-candidates']=get('readModuleUpdateCandidates','Results','admin','One explicit group/device/module historical observation and comparable later active local catalog releases, sorted numerically descending. No registry lookup, refresh, writes, deployment or claim of newest upstream release.','ModuleUpdateCandidates',[(400,'BadRequest'),(404,'NotFound'),(503,'Unavailable')],[param('Group'),query('id',ref('ModuleId'),True),query('device',ref('Identifier'),True)])
paths['/v1/modules/update-overview']=get('readModuleUpdateOverview','Results','admin','Complete explicit group/module overview for at most 64 devices. One historical observation snapshot and one current verified local catalog snapshot; 409 if roster exceeds the bound, no partial counts. Highest comparable candidate per eligible device, no registry access or task dispatch.','ModuleUpdateOverview',[(400,'BadRequest'),(404,'NotFound'),(409,'Conflict'),(503,'Unavailable')],[param('Group'),query('id',ref('ModuleId'),True)])
paths['/v1/modules/import']={'post':operation('importModuleRelease','Modules','admin','Explicit opt-in signed HTTPS import; checks admin and opt-in and reserves a single upload slot before body decoding; competing requests receive 409 without a parsed admission journal event. Verifies exact metadata and bytes, never assigns, installs or executes. 201 new, 200 exact repeat. 400 rejected input, 409 conflict, 503 unavailable or uncertain publication; inspect on-disk catalog before retry if outcome is uncertain. No Idempotency-Key required.',{'201':json_response('Imported.',ref('ImportReceipt')),'200':json_response('Already present.',ref('ImportReceipt'))},[(400,'BadRequest'),(409,'Conflict'),(413,'BodyTooLarge'),(415,'UnsupportedMedia'),(422,'InvalidJson'),(503,'Unavailable')],body='ImportRequest')}
paths['/v1/module-registry/releases']=get('readModuleRegistry','Modules','admin','Cached verified discovery index only; never contacts network. Optional AND filters return a subset of the signed index preserving sequence, freshness, original order and exact release pins. Empty or expired snapshot cannot be imported. Search is not publisher admission or installation. Separate registry opt-in required.','RegistrySnapshot',[(400,'BadRequest'),(503,'Unavailable')],[
 query('q',string(minLength=1,maxLength=128),False,'Case-insensitive substring of signed registry metadata (ID, version, publisher, title, description, source URL); UTF-8 byte limit, no outer whitespace or controls.'),
 query('id',ref('Identifier')),query('version',ref('Version')),query('publisher',ref('Identifier'))])
paths['/v1/module-registry/refresh']={'post':operation('refreshModuleRegistry','Modules','admin','Explicit refresh from one configured HTTPS origin with separate pinned index signature. Stores the exact last-good signed index atomically, rejects rollback, equivocation, future and expired indexes. Never admits or installs modules.',{'200':json_response('Verified snapshot.',ref('RegistrySnapshot'))},[(409,'Conflict'),(502,'Upstream'),(503,'Unavailable')])}
paths['/v1/module-registry/import-preview']={'post':operation('previewRegistryModuleImport','Modules','admin','Read-only exact fresh cached selection; compare local release identity/artifact and configured publisher ownership without fetching package bytes, reserving admission slot, or changing state. Does not require import opt-in; reports whether it is configured. Signature verification and admission not performed.',{'200':json_response('Advisory preview.',ref('RegistryImportPreview'))},[(400,'BadRequest'),(409,'Conflict'),(503,'Unavailable')],body='RegistrySelector')}
paths['/v1/module-registry/import']={'post':operation('importRegistryModule','Modules','admin','Exact selection from fresh cached sequence. Fetch fixed package path, verify size and both digests; then apply existing admission with independently trusted publisher. Requires both registry and catalog import opt-in; no install, queue or policy change.',{'201':json_response('Imported.',ref('ImportReceipt')),'200':json_response('Already present.',ref('ImportReceipt'))},[(400,'BadRequest'),(409,'Conflict'),(502,'Upstream'),(503,'Unavailable')],body='RegistrySelector')}
paths['/v1/modules/install-preview']={'post':operation('previewModuleInstall','Module tasks','admin','Read-only exact pin and bounded complete group roster, artifact and current inventory compatibility verification. No idempotency reservation, queue, lease, audit write, local permission or future dispatch guarantee.',{'200':json_response('Checked at snapshot.',ref('ModuleInstallPreview'))},[(400,'BadRequest'),(404,'NotFound'),(409,'Conflict'),(413,'BodyTooLarge'),(415,'UnsupportedMedia'),(422,'InvalidJson'),(503,'Unavailable')],body='InstallRequest')}
paths['/v1/modules/install']=post('installModuleRelease','Module tasks','Exact release and frozen roster. Independent local module.install grant. Service.read releases require explicit capability and fresh header; older agents cannot receive these.', 'InstallRequest')
paths['/v1/modules/replace']=post('replaceModuleRelease','Module tasks','Exact previous and target pins. Explicit restore flag. Local module.update grant; never automatic rollback.','ReplaceRequest')
paths['/v1/modules/remove']=post('removeModuleRelease','Module tasks','Exact previous pin; signed removal marker. Separate local module.remove grant, no active catalog required.','RemoveRequest',False)
paths['/v1/modules/status']=post('observeManagedModule','Module tasks','Queue actual installed/removed/missing check; local module.read grant. No active catalog required.','StatusRequest',False)
paths['/v1/modules/invoke']=post('invokeModuleRelease','Module tasks','Exact installed release, compatible agent, module.run permission and explicit host read capabilities. No implicit install or service control.','InvokeRequest')
paths['/v1/scripts']=get('listScripts','Scripts','admin','Separate global signed Bash/Lua source catalog; these are not installed modules.','ScriptList',[(503,'Unavailable')])
paths['/v1/scripts/run']=post('runSignedScript','Scripts','Exact signed script, frozen roster and local script.run permission; temporary execution only.','RunScriptRequest')
for kind in ('module','script'):
    paths[f'/v1/agent/{kind}-artifacts/{{task_id}}']={'get':operation('download'+kind.capitalize()+'Artifact','Agent artifacts','agent','Authenticated device with the exact active HTTPS lease and attempt, verified signed artifact from current trusted catalog. Agents with artifact-retry capability defer 408/429/502/503/504 or interrupted transfer before execution; the server leaves the existing lease to expire. The optional bounded transfer policy requires the retry header and limits waiting for a buffer slot to two seconds; busy returns 503. 401 terminates the running agent. 500 remains terminal (the server uses it for an artifact with changed catalog bytes).',{'200':resp('Artifact')},[(400,'BadRequest'),(404,'NotFound'),(503,'Unavailable')],[param('TaskId'),param('Attempt'),{'name':'x-stratum-artifact-retry','in':'header','required':False,'schema':{'type':'string','const':'1'},'description':'Supports temporary artifact fetch deferral before execution. Mandatory only under opt-in bounded transfer policy; not a permission. Repetition under that policy returns 403 before slot reservation.'}])}
paths['/v1/tasks']=get('listTaskResults','Results','group-reader','Admin or operator/viewer of group. Use batch_id from a managed task receipt; ordinary actions can also appear. Detail is a string (typed JSON for managed successful results); parse according to action. This generic read endpoint retains loopback developer mode.', 'TaskList',[(400,'BadRequest')],[param('Group'),query('batch_id',integer(1)),query('after',integer()),query('device',ref('Identifier')),query('recent',scalar('boolean'))],https=False)
spec={'openapi':'3.1.0','info':{'title':'Stratum managed modules and automation API (draft)','version':'0.1.0-draft','description':'Current local signed catalog, typed module lifecycle, scripts and task results. Experimental API, not an authorization boundary. All managed operations require actual TLS; examples use illustrative identities, digests and metadata, not real credentials or valid signatures.'},'servers':[{'url':'https://stratum.example:8092','description':'Example HTTPS server; use your configured host and trusted CA.'}],'security':[{'bearerAuth':[]}],'tags':[{'name':tag} for tag in ['Modules','Trust','Module tasks','Scripts','Agent artifacts','Results']],'paths':paths,'components':{'securitySchemes':{'bearerAuth':{'type':'http','scheme':'bearer','bearerFormat':'64 hex characters','description':'Use a scoped administrator/operator/viewer/device token as specified for each operation. Send exactly one Authorization field; repetition returns 401.'}},'parameters':parameters,'responses':responses,'schemas':schemas}}
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="reject stale generated JSON")
    args = parser.parse_args()
    path = ROOT / "docs/public/api/modules-draft.openapi.json"
    generated = json.dumps(spec, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        if path.read_text() != generated:
            raise SystemExit("modules-draft.openapi.json is stale; regenerate with tools/generate-module-api.py")
        print("PASS: generated managed API draft is current")
    else:
        path.write_text(generated)
        print(path.relative_to(ROOT))

if __name__ == "__main__":
    main()
