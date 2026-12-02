package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// The document read in JSON: in its order, anchors and merges resolved, a key
// of the mapping winning over a merged one; a key twice refused, which JSON
// would hold twice (revue R36).
func TestToJSON(t *testing.T) {
	got, err := toJSON([]byte(`
shared: &shared { b: 1, c: 2 }
z: { <<: *shared, c: 3, a: [x, "y"] }
`))
	if err != nil || string(got) != `{"shared":{"b":1,"c":2},"z":{"c":3,"a":["x","y"],"b":1}}` {
		t.Errorf("toJSON = %s, %v", got, err)
	}
	for name, tt := range map[string]struct{ yaml, err string }{
		"a key twice":            {"a:\n  b: 1\n  b: 2\n", `"b" twice`},
		"a merge of a list":      {"a: &l [x, y]\nb: { <<: *l }\n", "a merge (<<) of something else"},
		"a merge of a scalar":    {"b: { <<: x }\n", "a merge (<<) of something else"},
		"an alias to its holder": {"a: &x { b: *x }\n", "an alias to a node that holds it"},
		"a list holding itself":  {"a: &l [1, *l]\n", "an alias to a node that holds it"},
		"a merge of its holder":  {"a: &x { b: { <<: *x } }\n", "an alias to a node that holds it"},
		"a second document":      {"a: 1\n---\nb: 2\n", "one document"},
	} {
		if _, err := toJSON([]byte(tt.yaml)); err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: %v, want %q", name, err, tt.err)
		}
	}
	// An alias used twice, apart, is no loop.
	if got, err := toJSON([]byte("s: &s { x: 1 }\na: [*s, *s]\n")); err != nil || string(got) != `{"s":{"x":1},"a":[{"x":1},{"x":1}]}` {
		t.Errorf("an alias twice: %s, %v", got, err)
	}
	doc, err := JSON()
	if err != nil || !json.Valid(doc) {
		t.Fatalf("JSON: %v", err)
	}
}

// JSONAt changes the server alone, in its place: the document at "/", as
// written, is that of JSON.
func TestJSONAt(t *testing.T) {
	plain, err := JSON()
	if err != nil {
		t.Fatal(err)
	}
	if at, err := JSONAt("/"); err != nil || string(at) != string(plain) {
		t.Fatalf("at /: %v", err)
	}
	at, err := JSONAt("/auth/dispatcher")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(string(plain), `"servers":[{"url":"/"}]`, `"servers":[{"url":"/auth/dispatcher"}]`, 1); string(at) != want || want == string(plain) {
		t.Errorf("at /auth/dispatcher:\n%.300s", at)
	}
	var doc struct {
		Servers []struct{ URL string } `json:"servers"`
	}
	if err := json.Unmarshal(at, &doc); err != nil || len(doc.Servers) != 1 || doc.Servers[0].URL != "/auth/dispatcher" {
		t.Errorf("servers: %+v, %v", doc.Servers, err)
	}
}
