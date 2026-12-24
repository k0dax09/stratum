import sys
req = read_report_request(sys.stdin.buffer, "health-report")
metrics = [{"name": "packages_observed", "value": len(req["packages"])},
           {"name": "packages_installed", "value": sum(p["state"] == "installed" for p in req["packages"])}]
if req["inventory"] is not None:
    metrics.append({"name": "logical_cpus", "value": req["inventory"]["logical_cpus"]})
status = "warning" if any(p["state"] == "query_error" for p in req["packages"]) else "ok"
services = req.get("services", [])
if services:
    active = sum(s["state"] == "active" for s in services)
    metrics.extend([{"name": "services_observed", "value": len(services)},
                    {"name": "services_active", "value": active},
                    {"name": "services_failed", "value": sum(s["state"] == "failed" for s in services)}])
    if active != len(services):
        status = "warning"
write_report(sys.stdout.buffer, req, status, "Observed requested host data", metrics)
