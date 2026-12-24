package main

import (
	"os"
	stratum "stratum.local/module-sdk"
)

func main() {
	r, err := stratum.ReadReportRequest(os.Stdin, "health-report")
	if err != nil {
		os.Exit(1)
	}
	installed := int64(0)
	status := stratum.ReportOK
	for _, p := range r.Packages {
		if p.State == stratum.Installed {
			installed++
		}
		if p.State == stratum.ObservedError {
			status = stratum.ReportWarning
		}
	}
	metrics := []stratum.Metric{{Name: "packages_observed", Value: int64(len(r.Packages))}, {Name: "packages_installed", Value: installed}}
	if r.Inventory != nil {
		metrics = append(metrics, stratum.Metric{Name: "logical_cpus", Value: int64(r.Inventory.LogicalCPUs)})
	}
	if len(r.Services) > 0 {
		var active, failed int64
		for _, service := range r.Services {
			if service.State == stratum.ServiceActive {
				active++
			}
			if service.State == stratum.ServiceFailed {
				failed++
			}
		}
		metrics = append(metrics, stratum.Metric{Name: "services_observed", Value: int64(len(r.Services))}, stratum.Metric{Name: "services_active", Value: active}, stratum.Metric{Name: "services_failed", Value: failed})
		if active != int64(len(r.Services)) {
			status = stratum.ReportWarning
		}
	}
	report, err := stratum.NewReport("health-report", status, "Observed requested host data", metrics, nil)
	if err != nil || report.Write(os.Stdout) != nil {
		os.Exit(1)
	}
}
