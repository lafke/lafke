package advisory

import (
	"encoding/json"
	"testing"
)

func TestPruneEmptiesOnlyTheNamedArrays(t *testing.T) {
	in := `{"id":"versions","versions" : [ "1]", "2\"", ["3"] ],"a":{"binaries":[{"n":"[x]"}],"name":"versions"},"b":"\\","versions":[],"ranges":[1]}`
	want := `{"id":"versions","versions" : [],"a":{"binaries":[],"name":"versions"},"b":"\\","versions":[],"ranges":[1]}`
	if got := string(prune([]byte(in), "versions", "binaries")); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	for _, broken := range []string{`{"versions":["1"`, `{"a":"`, `"`, `{"versions":`, ``} {
		if got := string(prune([]byte(broken), "versions")); got != broken {
			t.Errorf("%q became %q", broken, got)
		}
	}
}

func FuzzPrune(f *testing.F) {
	f.Add([]byte(`{"versions":["a"],"x":{"binaries":[{}]}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		out := prune(raw, "versions", "binaries")
		if json.Valid(raw) && !json.Valid(out) {
			t.Fatalf("%q became invalid: %q", raw, out)
		}
	})
}
