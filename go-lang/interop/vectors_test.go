package interop

import (
	"encoding/json"
	"os"
	"testing"
)

// TestRustVectors verifies the shared test vectors of rust with this
// implementation and expects the same result code for every case.
func TestRustVectors(t *testing.T) {
	raw, err := os.ReadFile("../../rust/vectors/ect-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		VerifyRequest
		Cases []struct {
			Case
			Expected string `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	req := VerifyRequest{JWKS: file.JWKS}
	for _, c := range file.Cases {
		req.Cases = append(req.Cases, c.Case)
	}
	got, err := Verify(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		if got[c.Name] != c.Expected {
			t.Errorf("%s: got %s, want %s", c.Name, got[c.Name], c.Expected)
		}
	}
}
