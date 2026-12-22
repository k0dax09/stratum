import sys
req = read_report_request(sys.stdin.buffer, "health-report")
metrics = [{"name": "packages_observed", "value": len(req["packages"])},
           {"name": "packages_installed", "value": sum(p["state"] == "installed" for p in req["packages"])}]
if req["inventory"] is not None:
    metrics.append({"name": "logical_cpus", "value": req["inventory"]["logical_cpus"]})
status = "warning" if any(p["state"] == "query_error" for p in req["packages"]) else "ok"
write_report(sys.stdout.buffer, req, status, "Observed requested host data", metrics)
