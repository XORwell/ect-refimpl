package ect

import (
	"crypto/ecdsa"
	"errors"
	"testing"
	"time"
)

const (
	tAud     = "spiffe://example.org/ledger"
	tHash    = "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg"
	tAttempt = "550e8400-e29b-41d4-a716-446655440401"
	tUnknown = "550e8400-e29b-41d4-a716-446655440402"
	tOutcome = "550e8400-e29b-41d4-a716-446655440403"
	tWid     = "b1c2d3e4-f5a6-4789-8bcd-ef0123456789"
)

func statusPayload(jti, status string, iat int64, pred ...string) *Payload {
	if pred == nil {
		pred = []string{}
	}
	return &Payload{
		Iss: "spiffe://example.org/agent/refund", Aud: []string{tAud},
		Iat: iat, Exp: iat + 600, Jti: jti, Wid: tWid,
		ExecAct: "issue_refund", ExecStatus: status, Pred: pred,
	}
}

func statusOpts(key *ecdsa.PrivateKey, store ECTStore, now int64) VerifyOptions {
	o := DefaultVerifyOptions()
	o.VerifierID = tAud
	o.ResolveKey = func(string) (*ecdsa.PublicKey, error) { return &key.PublicKey, nil }
	o.Store = store
	o.Now = time.Unix(now, 0)
	o.ValidateUUIDs = true
	return o
}

func TestExecStatusAndAth(t *testing.T) {
	key, _ := GenerateKey()
	now := time.Now().Unix()
	co := CreateOptions{KeyID: "kid", ValidateUUIDs: true}

	p := statusPayload(tAttempt, StatusIntended, now)
	p.Ath = tHash
	if p.Performed() {
		t.Error("an attempt record is not a performed task")
	}
	tok, err := Create(p, key, co)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(tok, statusOpts(key, NewMemoryLedger(), now+1))
	if err != nil {
		t.Fatal(err)
	}
	if got.Payload.ExecStatus != StatusIntended || got.Payload.Ath != tHash {
		t.Errorf("claims lost: %+v", got.Payload)
	}
	if !statusPayload(tOutcome, "", now).Performed() {
		t.Error("absent exec_status means performed")
	}

	for _, st := range []string{StatusIntended, StatusUnknown} {
		bad := statusPayload(tOutcome, st, now)
		bad.OutHash = tHash
		if _, err := Create(bad, key, co); !errors.Is(err, ErrStatusOutHash) {
			t.Errorf("%s with out_hash: got %v", st, err)
		}
	}
	bad := statusPayload(tOutcome, "done", now)
	if _, err := Create(bad, key, co); !errors.Is(err, ErrExecStatus) {
		t.Errorf("undefined status: got %v", err)
	}
	ok := statusPayload(tOutcome, StatusNotPerformed, now)
	ok.OutHash = tHash
	if _, err := Create(ok, key, co); err != nil {
		t.Errorf("not_performed with out_hash: %v", err)
	}
	ok.Ath = "short"
	if _, err := Create(ok, key, co); !errors.Is(err, ErrHashFormat) {
		t.Errorf("malformed ath: got %v", err)
	}
}

func TestRepeatedPresentationAndConflict(t *testing.T) {
	key, _ := GenerateKey()
	now := time.Now().Unix()
	co := CreateOptions{KeyID: "kid", ValidateUUIDs: true}
	ledger := NewMemoryLedger()

	tok, _ := Create(statusPayload(tAttempt, StatusIntended, now), key, co)
	first, err := Verify(tok, statusOpts(key, ledger, now+1))
	if err != nil || first.Known {
		t.Fatalf("first presentation: known=%v err=%v", first != nil && first.Known, err)
	}
	seq, err := ledger.Append(tok, first.Payload)
	if err != nil {
		t.Fatal(err)
	}

	// The same token again: accepted as known, and not recorded a second time.
	again, err := Verify(tok, statusOpts(key, ledger, now+2))
	if err != nil || !again.Known {
		t.Fatalf("repeated presentation: %v", err)
	}
	if seq2, err := ledger.Append(tok, again.Payload); err != nil || seq2 != seq || ledger.Len() != 1 {
		t.Errorf("repeated append: seq=%d err=%v len=%d", seq2, err, ledger.Len())
	}

	// A different ECT under the same jti is rejected, also with another wid.
	twin := statusPayload(tAttempt, StatusPerformed, now)
	for _, wid := range []string{tWid, "c1c2d3e4-f5a6-4789-8bcd-ef0123456789"} {
		twin.Wid = wid
		other, _ := Create(twin, key, co)
		if _, err := Verify(other, statusOpts(key, ledger, now+2)); !errors.Is(err, ErrDuplicateJTI) {
			t.Errorf("conflicting ECT (wid %s): got %v", wid, err)
		}
		if _, err := ledger.Append(other, twin); !errors.Is(err, ErrTaskIDExists) {
			t.Errorf("conflicting append (wid %s): got %v", wid, err)
		}
	}
}

func TestOpenAttemptByPredecessorLookup(t *testing.T) {
	key, _ := GenerateKey()
	now := time.Now().Unix()
	co := CreateOptions{KeyID: "kid", ValidateUUIDs: true}
	ledger := NewMemoryLedger()
	record := func(p *Payload, at int64) {
		t.Helper()
		tok, err := Create(p, key, co)
		if err != nil {
			t.Fatal(err)
		}
		v, err := Verify(tok, statusOpts(key, ledger, at))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ledger.Append(tok, v.Payload); err != nil {
			t.Fatal(err)
		}
	}
	closed := func() bool {
		for _, s := range ledger.Successors(tAttempt) {
			if s.ExecAct == "issue_refund" &&
				(s.ExecStatus == StatusPerformed || s.ExecStatus == StatusNotPerformed) {
				return true
			}
		}
		return false
	}

	record(statusPayload(tAttempt, StatusIntended, now), now+1)
	if closed() {
		t.Error("attempt without successors must be open")
	}
	record(statusPayload(tUnknown, StatusUnknown, now+2, tAttempt), now+3)
	if closed() || len(ledger.Successors(tAttempt)) != 1 {
		t.Error("an unknown-outcome record must not close the attempt")
	}
	record(statusPayload(tOutcome, StatusPerformed, now+4, tAttempt, tUnknown), now+5)
	if !closed() || len(ledger.Successors(tAttempt)) != 2 {
		t.Error("the outcome record must close the attempt")
	}
}
