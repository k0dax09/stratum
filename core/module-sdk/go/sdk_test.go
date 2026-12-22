package stratum

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../conformance/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name, Kind, Input string
		Valid             bool
		Verdict           Verdict
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			input := strings.NewReader(v.Input)
			var err error
			var verdict Verdict
			switch v.Kind {
			case "ping":
				var ping Envelope
				ping, err = ReadPing(input, "probe")
				if err == nil {
					var out bytes.Buffer
					if err := ping.Pong().Write(&out); err != nil ||
						out.String() != "{\"id\":\"probe\",\"protocol\":1,\"schema\":\"ping\",\"payload\":\"pong\"}\n" {
						t.Fatalf("pong: %q, %v", out.String(), err)
					}
				}
			case "os_release":
				var obs OsRelease
				obs, err = ReadOsRelease(input)
				if err == nil {
					var out bytes.Buffer
					if err := obs.Write(&out); err != nil {
						t.Fatal(err)
					}
					got, err := ReadOsRelease(&out)
					if err != nil || got.ID != obs.ID ||
						((got.VersionID == nil) != (obs.VersionID == nil)) ||
						(got.VersionID != nil && *got.VersionID != *obs.VersionID) {
						t.Fatal("OS round trip", err)
					}
				}
			case "package_request":
				var request Request
				request, err = ReadRequest(input)
				if err == nil {
					verdict = request.Verdict()
					var out bytes.Buffer
					if err := request.Write(&out); err != nil {
						t.Fatal(err)
					}
					got, err := ReadRequest(&out)
					if err != nil || got != request {
						t.Fatalf("round trip: %+v, %v", got, err)
					}
				}
			case "verdict":
				verdict, err = ReadVerdict(input)
			default:
				t.Fatal("unknown vector kind:", v.Kind)
			}
			if (err == nil) != v.Valid || (err == nil && verdict != v.Verdict) {
				t.Fatalf("valid %v, verdict %q, err %v; want %v/%q", err == nil, verdict, err, v.Valid, v.Verdict)
			}
		})
	}
}

func TestFrameBoundaryAndUTF8(t *testing.T) {
	frame := "\"match\"" + strings.Repeat(" ", MessageLimit-len("\"match\""))
	if _, err := ReadVerdict(strings.NewReader(frame)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{frame + " ", "\"m\xffatch\"", "\"match\" {}"} {
		if _, err := ReadVerdict(strings.NewReader(invalid)); err == nil {
			t.Fatal("accepted an invalid frame")
		}
	}
	if err := writeFrame(io.Discard, strings.Repeat("a", MessageLimit)); err == nil {
		t.Fatal("wrote oversized frame")
	}
	if err := Match.Write(shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("wanted short write, got %v", err)
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }

func TestOsUnicode(t *testing.T) {
	for _, wire := range []string{
		`{"id":"\ud800"}`,
		`{"id":"\udc00"}`,
		`{"id":"\ud800\u0041"}`,
	} {
		if _, err := ReadOsRelease(strings.NewReader(wire)); err == nil {
			t.Fatalf("accepted invalid UTF-16 surrogate %s", wire)
		}
	}
	obs, err := ReadOsRelease(strings.NewReader(`{"id":"\ud83d\ude00"}`))
	if err != nil || obs.ID != "😀" {
		t.Fatalf("valid pair: %q, %v", obs.ID, err)
	}
}
