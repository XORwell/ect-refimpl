package interop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/XORwell/ect-refimpl/go-lang/ect"
	"github.com/go-jose/go-jose/v4"
)

const (
	archIss   = "spiffe://example.org/agent/ledger-test"
	archAud   = "https://audit.example.org"
	archKid   = "ledger-test-key"
	archWid   = "6f1d2c3b-4a59-4e8f-9a0b-1c2d3e4f5a6b"
	archSkew  = 30
	archMaxAg = 900 // 15 minutes, the draft's recommended maximum "iat" age
)

// syntheticLedger signs n receipts, step seconds apart, each one a child of the
// one before (a chain in one workflow). It returns the public JWKS, the tokens
// and the time each one was recorded (its "iat").
func syntheticLedger(t *testing.T, n int, start, step int64) (JWKS, []string, []int64) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK, err := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: archKid, Algorithm: "ES256"}.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(pubJWK, &m); err != nil {
		t.Fatal(err)
	}
	m["sub"] = archIss
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	var tokens []string
	var recorded []int64
	prev := ""
	for i := 0; i < n; i++ {
		iat := start + int64(i)*step
		pred := []string{}
		if prev != "" {
			pred = []string{prev}
		}
		jti := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		p := &ect.Payload{
			Iss:     archIss,
			Aud:     ect.Audience{archAud},
			Iat:     iat,
			Exp:     iat + 600,
			Jti:     jti,
			Wid:     archWid,
			ExecAct: "step",
			Pred:    pred,
		}
		opts := ect.DefaultCreateOptions()
		opts.KeyID = archKid
		opts.ValidateUUIDs = true
		tok, err := ect.Create(p, priv, opts)
		if err != nil {
			t.Fatalf("receipt %d: %v", i+1, err)
		}
		tokens = append(tokens, tok)
		recorded = append(recorded, iat)
		prev = jti
	}
	return JWKS{Keys: []json.RawMessage{raw}}, tokens, recorded
}

// ledgerCases builds one case per receipt: receipt n is verified (archival, at
// its recording time) with receipts 1..n-1 as prior tokens. perPrior selects
// whether each prior token carries its own recording time.
func ledgerCases(tokens []string, recorded []int64, perPrior bool) []Case {
	var cases []Case
	for i := range tokens {
		ctx := Context{
			Audience:    archAud,
			Time:        TimeProfile{Profile: "archival", RecordedAt: recorded[i]},
			Skew:        archSkew,
			MaxIATAge:   archMaxAg,
			PriorTokens: append([]string{}, tokens[:i]...),
			PriorNow:    recorded[i],
		}
		if perPrior {
			ctx.PriorRecordedAt = append([]int64{}, recorded[:i]...)
		}
		cases = append(cases, Case{Name: fmt.Sprint(i + 1), Token: tokens[i], Context: ctx})
	}
	return cases
}

// TestArchivalLedgerLongerThanMaxAge verifies a ledger spanning 40 minutes
// (5 receipts, 10 minutes apart; longer than the 15-minute maximum "iat" age).
// Each receipt, and each earlier receipt it depends on, is verified at its own
// recording time, as in the draft's L3 ledger verification.
func TestArchivalLedgerLongerThanMaxAge(t *testing.T) {
	jwks, tokens, recorded := syntheticLedger(t, 5, 1_790_000_000, 600)
	if span := recorded[len(recorded)-1] - recorded[0]; span <= archMaxAg {
		t.Fatalf("ledger spans %ds, want more than %ds", span, archMaxAg)
	}
	got, err := Verify(VerifyRequest{JWKS: jwks, Cases: ledgerCases(tokens, recorded, true)})
	if err != nil {
		t.Fatal(err)
	}
	for i := range tokens {
		if code := got[fmt.Sprint(i+1)]; code != "valid" {
			t.Errorf("receipt %d: got %s, want valid", i+1, code)
		}
	}
}

// TestSingleNowRejectsLongLedger documents why per-token times are needed:
// with one "now" for all prior tokens, the first receipt is older than the
// maximum "iat" age when the last one is verified.
func TestSingleNowRejectsLongLedger(t *testing.T) {
	jwks, tokens, recorded := syntheticLedger(t, 5, 1_790_000_000, 600)
	_, err := Verify(VerifyRequest{JWKS: jwks, Cases: ledgerCases(tokens, recorded, false)})
	if err == nil || !strings.Contains(err.Error(), "prior token rejected") {
		t.Fatalf("got %v, want a prior token rejected for its age", err)
	}
}

// TestArchivalLedgerStillChecksDAG makes sure archival times do not weaken the
// DAG check: a receipt whose parent is missing from the prior tokens fails.
func TestArchivalLedgerStillChecksDAG(t *testing.T) {
	jwks, tokens, recorded := syntheticLedger(t, 3, 1_790_000_000, 600)
	c := Case{
		Name:  "gap",
		Token: tokens[2], // parent is receipt 2, which is left out
		Context: Context{
			Audience:        archAud,
			Time:            TimeProfile{Profile: "archival", RecordedAt: recorded[2]},
			Skew:            archSkew,
			MaxIATAge:       archMaxAg,
			PriorTokens:     []string{tokens[0]},
			PriorRecordedAt: []int64{recorded[0]},
		},
	}
	got, err := Verify(VerifyRequest{JWKS: jwks, Cases: []Case{c}})
	if err != nil {
		t.Fatal(err)
	}
	if got["gap"] != "unknown_parent" {
		t.Errorf("got %s, want unknown_parent", got["gap"])
	}
}

// TestPriorRecordedAtLengthMismatch rejects a context whose per-token times do
// not line up with its prior tokens.
func TestPriorRecordedAtLengthMismatch(t *testing.T) {
	jwks, tokens, recorded := syntheticLedger(t, 2, 1_790_000_000, 600)
	c := ledgerCases(tokens, recorded, true)[1]
	c.Context.PriorRecordedAt = []int64{}
	if _, err := Verify(VerifyRequest{JWKS: jwks, Cases: []Case{c}}); err == nil {
		t.Fatal("want an error for mismatched prior_recorded_at")
	}
}
