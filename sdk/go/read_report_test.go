package stratum

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestReadReportStrict(t *testing.T) {
	good := `{"id":"report","protocol":1,"schema":"read_report","inventory":null,"os_release":{"id":"altlinux","version_id":null},"packages":[]}`
	req, err := ReadReportRequest(strings.NewReader(good), "report")
	if err != nil || req.OSRelease.ID != "altlinux" {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(good, `"version_id":null`, `"wrong":null`, 1), strings.Replace(good, `"protocol":1`, `"protocol":1.0`, 1), strings.Replace(good, `"id":"report"`, `"id":"report","id":"report"`, 1)} {
		if _, err := ReadReportRequest(strings.NewReader(bad), "report"); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	out, err := NewReport("report", ReportOK, "OK", []Metric{{"count", 2}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := out.Write(&buf); err != nil {
		t.Fatal(err)
	}
	parsed, err := ReadReport(bytes.NewReader(buf.Bytes()), "report")
	if err != nil || parsed.Metrics[0].Value != 2 {
		t.Fatal(err)
	}
	if _, err := NewReport("report", ReportOK, "OK", []Metric{{"count", 1}}, []Label{{"count", "x"}}); err == nil {
		t.Fatal("duplicate name accepted")
	}
}

func TestSharedReadReportVectors(t *testing.T) {
	raw, err := os.ReadFile("../conformance/read-report-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Input string `json:"input"`
		Valid bool   `json:"valid"`
	}
	if json.Unmarshal(raw, &cases) != nil {
		t.Fatal("invalid vectors")
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var err error
			if c.Kind == "request" {
				_, err = ReadReportRequest(strings.NewReader(c.Input), "report")
			} else {
				_, err = ReadReport(strings.NewReader(c.Input), "report")
			}
			if (err == nil) != c.Valid {
				t.Fatalf("expected %v got %v", c.Valid, err)
			}
		})
	}
}

func TestServiceObservationOptInPreservesLegacyJSON(t *testing.T) {
	legacy := `{"id":"report","protocol":1,"schema":"read_report","inventory":null,"os_release":{"id":"altlinux","version_id":null},"packages":[]}`
	req, err := ReadReportRequest(strings.NewReader(legacy), "report")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(req)
	if err != nil || bytes.Contains(encoded, []byte("services")) {
		t.Fatalf("legacy wire changed: %s %v", encoded, err)
	}
	extended := `{"id":"report","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[],"services":[{"name":"sshd.service","state":"active"}]}`
	req, err = ReadReportRequest(strings.NewReader(extended), "report")
	if err != nil || len(req.Services) != 1 || req.Services[0].State != ServiceActive {
		t.Fatalf("service observation: %+v %v", req, err)
	}
}
