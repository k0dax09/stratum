package stratum

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const ReadReportSchema = "read_report"
const ReadReportRequestLimit = 4096

type Inventory struct {
	Architecture       string `json:"architecture"`
	LogicalCPUs        uint32 `json:"logical_cpus"`
	RAMBytes           uint64 `json:"ram_bytes"`
	RootTotalBytes     uint64 `json:"root_total_bytes"`
	RootAvailableBytes uint64 `json:"root_available_bytes"`
}
type ReportOS struct {
	ID        string  `json:"id"`
	VersionID *string `json:"version_id"`
}
type ReportPackage struct {
	Name    string  `json:"name"`
	State   State   `json:"state"`
	Version *string `json:"version"`
}
type ServiceState string

const (
	ServiceActive     ServiceState = "active"
	ServiceInactive   ServiceState = "inactive"
	ServiceFailed     ServiceState = "failed"
	ServiceMissing    ServiceState = "missing"
	ServiceUnknown    ServiceState = "unknown"
	ServiceQueryError ServiceState = "query_error"
)

type ReportService struct {
	Name  string       `json:"name"`
	State ServiceState `json:"state"`
}
type ReportRequest struct {
	ID        string          `json:"id"`
	Protocol  uint32          `json:"protocol"`
	Schema    string          `json:"schema"`
	Inventory *Inventory      `json:"inventory"`
	OSRelease *ReportOS       `json:"os_release"`
	Packages  []ReportPackage `json:"packages"`
	Services  []ReportService `json:"services,omitempty"`
}
type Metric struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
}
type Label struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type ReportStatus string

const (
	ReportOK       ReportStatus = "ok"
	ReportWarning  ReportStatus = "warning"
	ReportCritical ReportStatus = "critical"
)

type Report struct {
	ID       string       `json:"id"`
	Protocol uint32       `json:"protocol"`
	Schema   string       `json:"schema"`
	Status   ReportStatus `json:"status"`
	Summary  string       `json:"summary"`
	Metrics  []Metric     `json:"metrics"`
	Labels   []Label      `json:"labels"`
}

func reportFrame(r io.Reader, limit int) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, int64(limit+1)))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit || !utf8.Valid(raw) || !json.Valid(raw) || !validSurrogates(raw) {
		return nil, invalid
	}
	return raw, nil
}
func reportObject(raw []byte, nullable map[string]bool, allowed ...string) (map[string]json.RawMessage, error) {
	return reportObjectOptional(raw, nullable, nil, allowed...)
}
func reportObjectOptional(raw []byte, nullable map[string]bool, optional map[string]bool, required ...string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	result := make(map[string]json.RawMessage, len(required)+len(optional))
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, invalid
		}
		if _, dup := result[name]; dup {
			return nil, invalid
		}
		known := optional[name]
		for _, k := range required {
			known = known || name == k
		}
		if !known {
			return nil, invalid
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || (!nullable[name] && bytes.Equal(value, []byte("null"))) {
			return nil, invalid
		}
		result[name] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, invalid
	}
	for _, name := range required {
		if _, ok := result[name]; !ok {
			return nil, invalid
		}
	}
	return result, nil
}
func reportID(id string) bool {
	return atom(id, "_-", 64, false) && id != "os_release" && id != "os-release"
}
func serviceName(name string) bool {
	return len(name) >= 9 && atom(name, "_.@-", 128, true) && strings.HasSuffix(name, ".service") && !strings.Contains(name, "..")
}
func (r ReportRequest) valid(id string) bool {
	if !reportID(id) || r.ID != id || r.Protocol != 1 || r.Schema != ReadReportSchema || r.Packages == nil || len(r.Packages) > 4 || len(r.Services) > 4 || (r.Inventory == nil && r.OSRelease == nil && len(r.Packages) == 0 && len(r.Services) == 0) {
		return false
	}
	if i := r.Inventory; i != nil && (!atom(i.Architecture, "._-", 32, false) || i.LogicalCPUs < 1 || i.LogicalCPUs > 4096 || i.RAMBytes == 0 || i.RootTotalBytes == 0 || i.RootAvailableBytes > i.RootTotalBytes) {
		return false
	}
	if o := r.OSRelease; o != nil && (!atom(o.ID, "._-", 64, false) || (o.VersionID != nil && !atom(*o.VersionID, ":._+~-^", 128, false))) {
		return false
	}
	names := map[string]bool{}
	for _, p := range r.Packages {
		if !atom(p.Name, "@._+-", 128, true) || names[p.Name] {
			return false
		}
		names[p.Name] = true
		switch p.State {
		case Installed:
			if p.Version == nil || !atom(*p.Version, ":._+~-^", 128, false) {
				return false
			}
		case ObservedMissing, ObservedError:
			if p.Version != nil {
				return false
			}
		default:
			return false
		}
	}
	names = map[string]bool{}
	for _, service := range r.Services {
		if !serviceName(service.Name) || names[service.Name] {
			return false
		}
		names[service.Name] = true
		switch service.State {
		case ServiceActive, ServiceInactive, ServiceFailed, ServiceMissing, ServiceUnknown, ServiceQueryError:
		default:
			return false
		}
	}
	return true
}
func ReadReportRequest(r io.Reader, id string) (ReportRequest, error) {
	var req ReportRequest
	raw, err := reportFrame(r, ReadReportRequestLimit)
	if err != nil {
		return req, err
	}
	m, err := reportObjectOptional(raw, map[string]bool{"inventory": true, "os_release": true}, map[string]bool{"services": true}, "id", "protocol", "schema", "inventory", "os_release", "packages")
	if err != nil || fields(m, map[string]any{"id": &req.ID, "protocol": &req.Protocol, "schema": &req.Schema}) != nil {
		return req, invalid
	}
	if !bytes.Equal(m["inventory"], []byte("null")) {
		i, err := reportObject(m["inventory"], nil, "architecture", "logical_cpus", "ram_bytes", "root_total_bytes", "root_available_bytes")
		if err != nil {
			return req, invalid
		}
		var v Inventory
		if fields(i, map[string]any{"architecture": &v.Architecture, "logical_cpus": &v.LogicalCPUs, "ram_bytes": &v.RAMBytes, "root_total_bytes": &v.RootTotalBytes, "root_available_bytes": &v.RootAvailableBytes}) != nil {
			return req, invalid
		}
		req.Inventory = &v
	}
	if !bytes.Equal(m["os_release"], []byte("null")) {
		o, err := reportObject(m["os_release"], map[string]bool{"version_id": true}, "id", "version_id")
		if err != nil {
			return req, invalid
		}
		var v ReportOS
		if fields(o, map[string]any{"id": &v.ID, "version_id": &v.VersionID}) != nil {
			return req, invalid
		}
		req.OSRelease = &v
	}
	var packages []json.RawMessage
	if json.Unmarshal(m["packages"], &packages) != nil || packages == nil || len(packages) > 4 {
		return req, invalid
	}
	req.Packages = make([]ReportPackage, 0, len(packages))
	for _, raw := range packages {
		m, err := reportObject(raw, map[string]bool{"version": true}, "name", "state", "version")
		if err != nil {
			return req, invalid
		}
		var p ReportPackage
		if fields(m, map[string]any{"name": &p.Name, "state": &p.State, "version": &p.Version}) != nil {
			return req, invalid
		}
		req.Packages = append(req.Packages, p)
	}
	if servicesRaw, present := m["services"]; present {
		var services []json.RawMessage
		if json.Unmarshal(servicesRaw, &services) != nil || len(services) == 0 || len(services) > 4 {
			return req, invalid
		}
		req.Services = make([]ReportService, 0, len(services))
		for _, raw := range services {
			service, err := reportObject(raw, nil, "name", "state")
			if err != nil {
				return req, invalid
			}
			var value ReportService
			if fields(service, map[string]any{"name": &value.Name, "state": &value.State}) != nil {
				return req, invalid
			}
			req.Services = append(req.Services, value)
		}
	}
	if !req.valid(id) {
		return req, invalid
	}
	return req, nil
}
func boundedText(s string, max int) bool {
	if len(s) < 1 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func (r Report) valid(id string) bool {
	if !reportID(id) || r.ID != id || r.Protocol != 1 || r.Schema != ReadReportSchema || (r.Status != ReportOK && r.Status != ReportWarning && r.Status != ReportCritical) || !boundedText(r.Summary, 128) || r.Metrics == nil || r.Labels == nil || len(r.Metrics) > 8 || len(r.Labels) > 4 {
		return false
	}
	names := map[string]bool{}
	for _, m := range r.Metrics {
		if !atom(m.Name, "._-", 32, false) || names[m.Name] {
			return false
		}
		names[m.Name] = true
	}
	for _, l := range r.Labels {
		if !atom(l.Name, "._-", 32, false) || names[l.Name] || !boundedText(l.Value, 64) {
			return false
		}
		names[l.Name] = true
	}
	return true
}
func NewReport(id string, status ReportStatus, summary string, metrics []Metric, labels []Label) (Report, error) {
	if metrics == nil {
		metrics = []Metric{}
	}
	if labels == nil {
		labels = []Label{}
	}
	r := Report{id, 1, ReadReportSchema, status, summary, metrics, labels}
	if !r.valid(id) {
		return r, invalid
	}
	return r, nil
}
func (r Report) Write(w io.Writer) error {
	if !r.valid(r.ID) {
		return invalid
	}
	return writeFrame(w, r)
}
func ReadReport(r io.Reader, id string) (Report, error) {
	var out Report
	raw, err := reportFrame(r, MessageLimit)
	if err != nil {
		return out, err
	}
	m, err := reportObject(raw, nil, "id", "protocol", "schema", "status", "summary", "metrics", "labels")
	if err != nil || fields(m, map[string]any{"id": &out.ID, "protocol": &out.Protocol, "schema": &out.Schema, "status": &out.Status, "summary": &out.Summary}) != nil {
		return out, invalid
	}
	var metrics, labels []json.RawMessage
	if json.Unmarshal(m["metrics"], &metrics) != nil || json.Unmarshal(m["labels"], &labels) != nil || metrics == nil || labels == nil || len(metrics) > 8 || len(labels) > 4 {
		return out, invalid
	}
	out.Metrics = make([]Metric, 0, len(metrics))
	out.Labels = make([]Label, 0, len(labels))
	for _, raw := range metrics {
		m, err := reportObject(raw, nil, "name", "value")
		if err != nil {
			return out, invalid
		}
		var metric Metric
		if fields(m, map[string]any{"name": &metric.Name, "value": &metric.Value}) != nil {
			return out, invalid
		}
		out.Metrics = append(out.Metrics, metric)
	}
	for _, raw := range labels {
		m, err := reportObject(raw, nil, "name", "value")
		if err != nil {
			return out, invalid
		}
		var label Label
		if fields(m, map[string]any{"name": &label.Name, "value": &label.Value}) != nil {
			return out, invalid
		}
		out.Labels = append(out.Labels, label)
	}
	if !out.valid(id) {
		return out, invalid
	}
	return out, nil
}
