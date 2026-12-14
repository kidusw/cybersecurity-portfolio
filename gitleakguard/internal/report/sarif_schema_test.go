package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
)

// The official SARIF 2.1.0 schema (errata 01), as published by OASIS at
// https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
// and vendored unchanged; the hash proves it is unchanged.
const (
	sarifSchemaFile   = "sarif-schema-2.1.0.json"
	sarifSchemaSHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
)

// loadOfficialSARIFSchema loads the official schema. It is written in JSON Schema
// draft-04, which the validator does not read, so the two root keywords
// that differ are translated to draft-07: $schema, and id (draft-07 $id).
// The schema uses nothing else whose meaning changed between the drafts (no
// boolean exclusiveMinimum, only local $refs); TestSARIFSchemaUsesOnlyPortableKeywords
// checks that.
func loadOfficialSARIFSchema(t *testing.T) *jsonschema.Resolved {
	t.Helper()
	raw := officialSchema(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["$schema"] != "http://json-schema.org/draft-04/schema#" {
		t.Fatalf("schema draft %v", doc["$schema"])
	}
	doc["$schema"] = "http://json-schema.org/draft-07/schema#"
	doc["$id"] = doc["id"]
	delete(doc, "id")
	draft7, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(draft7, &s); err != nil {
		t.Fatal(err)
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func officialSchema(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", sarifSchemaFile))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != sarifSchemaSHA256 {
		t.Fatalf("%s has changed: sha256 %x", sarifSchemaFile, sum)
	}
	return raw
}

// TestSARIFSchemaUsesOnlyPortableKeywords guards the draft translation: a
// keyword whose meaning differs between draft-04 and draft-07 would make
// the validation below check something else than the standard says.
func TestSARIFSchemaUsesOnlyPortableKeywords(t *testing.T) {
	var doc any
	if err := json.Unmarshal(officialSchema(t), &doc); err != nil {
		t.Fatal(err)
	}
	var walk func(v any, path string, inProperties bool)
	walk = func(v any, path string, inProperties bool) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				if !inProperties {
					switch k {
					case "exclusiveMinimum", "exclusiveMaximum", "dependencies":
						t.Errorf("%s/%s: keyword changed meaning after draft-04", path, k)
					case "id":
						if path != "" {
							t.Errorf("%s/id: a nested id is a base-URI change in draft-04", path)
						}
					case "$ref":
						if ref, _ := child.(string); len(ref) == 0 || ref[0] != '#' {
							t.Errorf("%s: remote $ref %v", path, child)
						}
					}
				}
				walk(child, path+"/"+k, !inProperties && (k == "properties" || k == "definitions"))
			}
		case []any:
			for i, child := range v {
				walk(child, fmt.Sprintf("%s/%d", path, i), false)
			}
		}
	}
	walk(doc, "", false)
}

// TestSARIFMatchesTheOfficialSchema validates the SARIF for the corpus,
// as files and as history, with and without suppressed results.
func TestSARIFMatchesTheOfficialSchema(t *testing.T) {
	schema := loadOfficialSARIFSchema(t)
	for _, history := range []bool{false, true} {
		rep, rs, _ := corpusScan(t, history)
		out := render(t, rep, rs)
		for _, name := range []string{"sarif allowed=false", "sarif allowed=true"} {
			validate(t, schema, fmt.Sprintf("history=%v %s", history, name), out[name])
		}
	}
	rep, rs, _ := corpusScan(t, false)
	var log map[string]any
	if err := json.Unmarshal(render(t, rep, rs)["sarif allowed=false"], &log); err != nil {
		t.Fatal(err)
	}
	// The validator must reject what the standard forbids, or the check
	// above proves nothing.
	result := log["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)
	result["level"] = "fatal"
	if schema.Validate(log) == nil {
		t.Error(`the schema accepted level "fatal"`)
	}
	result["level"] = "error"
	result["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)["region"].(map[string]any)["startLine"] = 0
	if schema.Validate(log) == nil {
		t.Error("the schema accepted startLine 0")
	}
}
