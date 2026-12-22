// Package stratum implements the local Stratum ping and package-assess wire
// contracts. It does not query packages or load modules.
package stratum

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

const MessageLimit = 512
const PingProtocol uint32 = 1

var invalid = errors.New("invalid Stratum message")

func readFrame(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MessageLimit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MessageLimit || !utf8.Valid(raw) || !json.Valid(raw) || !validSurrogates(raw) {
		return nil, invalid
	}
	return raw, nil
}

// encoding/json silently replaces lone UTF-16 surrogates. Reject those before
// decoding to match Rust/Python and prevent loss of legacy OS metadata.
func validSurrogates(raw []byte) bool {
	inside := false
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			inside = !inside
		case '\\':
			if !inside {
				continue
			}
			i++
			if raw[i] != 'u' {
				continue
			}
			code, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
			if err != nil {
				return false
			}
			i += 4
			if code >= 0xdc00 && code <= 0xdfff {
				return false
			}
			if code >= 0xd800 && code <= 0xdbff {
				if i+6 >= len(raw) || string(raw[i+1:i+3]) != "\\u" {
					return false
				}
				low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
				if err != nil || low < 0xdc00 || low > 0xdfff {
					return false
				}
				i += 6
			}
		}
	}
	return true
}

func writeFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > MessageLimit {
		return invalid
	}
	n, err := w.Write(raw)
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return err
}

// object enforces exact spelling, required fields, and rejects duplicates.
// encoding/json's default struct matching is case-insensitive and accepts repeats.
func object(raw []byte, allowed ...string) (map[string]json.RawMessage, error) {
	return objectNullable(raw, "", allowed...)
}

func objectNullable(raw []byte, nullable string, allowed ...string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	result := make(map[string]json.RawMessage, len(allowed))
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, invalid
		}
		if _, duplicate := result[name]; duplicate {
			return nil, invalid
		}
		known := false
		for _, key := range allowed {
			known = known || name == key
		}
		if !known {
			return nil, invalid
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil || (name != nullable && bytes.Equal(value, []byte("null"))) {
			return nil, invalid
		}
		result[name] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, invalid
	}
	return result, nil
}

func fields(m map[string]json.RawMessage, required map[string]any) error {
	for name, into := range required {
		value, ok := m[name]
		if !ok || json.Unmarshal(value, into) != nil {
			return invalid
		}
	}
	return nil
}

func alphaNum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func atom(value, extras string, limit int, alphaFirst bool) bool {
	if len(value) == 0 || len(value) > limit || (alphaFirst && !alphaNum(value[0])) {
		return false
	}
	for i := range value {
		if !alphaNum(value[i]) && bytes.IndexByte([]byte(extras), value[i]) < 0 {
			return false
		}
	}
	return true
}

type Envelope struct {
	ID       string `json:"id"`
	Protocol uint32 `json:"protocol"`
	Schema   string `json:"schema"`
	Payload  string `json:"payload"`
}

func NewPing(id string) Envelope { return Envelope{id, PingProtocol, "ping", "ping"} }

// ReadPing expects the request for the module's configured ID.
func ReadPing(r io.Reader, id string) (Envelope, error) {
	raw, err := readFrame(r)
	if err != nil {
		return Envelope{}, err
	}
	m, err := object(raw, "id", "protocol", "schema", "payload")
	var ping Envelope
	if err != nil || fields(m, map[string]any{
		"id": &ping.ID, "protocol": &ping.Protocol, "schema": &ping.Schema, "payload": &ping.Payload,
	}) != nil || ping != NewPing(id) || !atom(id, "_-", 64, false) || id == "os_release" || id == "os-release" {
		return Envelope{}, invalid
	}
	return ping, nil
}

func (e Envelope) Write(w io.Writer) error {
	if !atom(e.ID, "_-", 64, false) || e.ID == "os_release" || e.ID == "os-release" || e.Protocol != PingProtocol ||
		e.Schema != "ping" || (e.Payload != "ping" && e.Payload != "pong") {
		return invalid
	}
	return writeFrame(w, e)
}

func (e Envelope) Pong() Envelope {
	e.Payload = "pong"
	return e
}

type State string

const (
	Installed       State = "installed"
	ObservedMissing State = "missing"
	ObservedError   State = "query_error"
)

type Observation struct {
	State   State  `json:"state"`
	Version string `json:"version,omitempty"`
}

type Request struct {
	Package        string      `json:"package"`
	DesiredVersion string      `json:"desired_version"`
	Observation    Observation `json:"observation"`
}

type Verdict string

const (
	Match      Verdict = "match"
	Mismatch   Verdict = "mismatch"
	Missing    Verdict = "missing"
	QueryError Verdict = "query_error"
)

func (q Request) validate() error {
	if !atom(q.Package, "@._+-", 128, true) || !atom(q.DesiredVersion, ":._+~-^", 128, false) {
		return invalid
	}
	switch q.Observation.State {
	case Installed:
		if atom(q.Observation.Version, ":._+~-^", 128, false) {
			return nil
		}
	case ObservedMissing, ObservedError:
		if q.Observation.Version == "" {
			return nil
		}
	}
	return invalid
}

func ReadRequest(r io.Reader) (Request, error) {
	raw, err := readFrame(r)
	if err != nil {
		return Request{}, err
	}
	m, err := object(raw, "package", "desired_version", "observation")
	var q Request
	if err != nil || fields(m, map[string]any{"package": &q.Package, "desired_version": &q.DesiredVersion}) != nil {
		return Request{}, invalid
	}
	observation, err := object(m["observation"], "state", "version")
	if err != nil || fields(observation, map[string]any{"state": &q.Observation.State}) != nil {
		return Request{}, invalid
	}
	if q.Observation.State == Installed {
		if fields(observation, map[string]any{"version": &q.Observation.Version}) != nil {
			return Request{}, invalid
		}
	} else if _, present := observation["version"]; present {
		return Request{}, invalid
	}
	if err := q.validate(); err != nil {
		return Request{}, err
	}
	return q, nil
}

func (q Request) Write(w io.Writer) error {
	if err := q.validate(); err != nil {
		return err
	}
	return writeFrame(w, q)
}

func (q Request) Verdict() Verdict {
	switch q.Observation.State {
	case Installed:
		if q.Observation.Version == q.DesiredVersion {
			return Match
		}
		return Mismatch
	case ObservedMissing:
		return Missing
	default:
		return QueryError
	}
}

func ReadVerdict(r io.Reader) (Verdict, error) {
	raw, err := readFrame(r)
	if err != nil {
		return "", err
	}
	var v Verdict
	if json.Unmarshal(raw, &v) != nil || !v.valid() {
		return "", invalid
	}
	return v, nil
}

func (v Verdict) valid() bool {
	return v == Match || v == Mismatch || v == Missing || v == QueryError
}

func (v Verdict) Write(w io.Writer) error {
	if !v.valid() {
		return invalid
	}
	return writeFrame(w, v)
}

// OsRelease is legacy agent-supplied OS metadata; it is not a package observation.
type OsRelease struct {
	ID        string  `json:"id"`
	VersionID *string `json:"version_id"`
}

func ReadOsRelease(r io.Reader) (OsRelease, error) {
	raw, err := readFrame(r)
	if err != nil {
		return OsRelease{}, err
	}
	m, err := objectNullable(raw, "version_id", "id", "version_id")
	var out OsRelease
	if err != nil || fields(m, map[string]any{"id": &out.ID}) != nil {
		return OsRelease{}, invalid
	}
	if version, ok := m["version_id"]; ok && json.Unmarshal(version, &out.VersionID) != nil {
		return OsRelease{}, invalid
	}
	return out, nil
}

func (o OsRelease) Write(w io.Writer) error {
	if !utf8.ValidString(o.ID) || (o.VersionID != nil && !utf8.ValidString(*o.VersionID)) {
		return invalid
	}
	return writeFrame(w, o)
}
