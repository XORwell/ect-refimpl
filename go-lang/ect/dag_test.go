package ect

import (
	"errors"
	"testing"
	"time"
)

func TestValidateDAG_Root(t *testing.T) {
	store := NewMemoryLedger()
	payload := &Payload{
		Jti:  "jti-001",
		Wid:  "wf-1",
		Pred: []string{},
	}
	err := ValidateDAG(payload, store, DefaultDAGConfig())
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateDAG_DuplicateJti(t *testing.T) {
	store := NewMemoryLedger()
	_, _ = store.Append("dummy-jws", &Payload{Jti: "jti-001", Wid: "wf-1", Pred: []string{}})
	payload := &Payload{Jti: "jti-001", Wid: "wf-1", Pred: []string{}}
	err := ValidateDAG(payload, store, DefaultDAGConfig())
	if err == nil {
		t.Fatal("expected error for duplicate jti")
	}
}

func TestValidateDAG_PredExists(t *testing.T) {
	store := NewMemoryLedger()
	_, _ = store.Append("jws1", &Payload{Jti: "jti-001", Wid: "wf-1", Pred: []string{}, Iat: time.Now().Unix() - 60})
	payload := &Payload{
		Jti:  "jti-002",
		Wid:  "wf-1",
		Pred: []string{"jti-001"},
		Iat:  time.Now().Unix(),
	}
	err := ValidateDAG(payload, store, DefaultDAGConfig())
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateDAG_PredNotFound(t *testing.T) {
	store := NewMemoryLedger()
	payload := &Payload{
		Jti:  "jti-002",
		Pred: []string{"jti-missing"},
		Iat:  time.Now().Unix(),
	}
	err := ValidateDAG(payload, store, DefaultDAGConfig())
	if err == nil {
		t.Fatal("expected error when predecessor not found")
	}
}

func TestValidateDAG_DepthLimit(t *testing.T) {
	store := NewMemoryLedger()
	now := time.Now().Unix()
	// Chain: jti-1 -> jti-2 -> jti-3 -> ...; validate with maxAncestorLimit=2 so we exceed it
	_, _ = store.Append("jws1", &Payload{Jti: "jti-1", Wid: "wf", Pred: []string{}, Iat: now - 100})
	_, _ = store.Append("jws2", &Payload{Jti: "jti-2", Wid: "wf", Pred: []string{"jti-1"}, Iat: now - 50})
	cfg := DAGConfig{ClockSkewTolerance: DefaultClockSkewTolerance, MaxAncestorLimit: 2}
	payload := &Payload{Jti: "jti-3", Wid: "wf", Pred: []string{"jti-2"}, Iat: now}
	err := ValidateDAG(payload, store, cfg)
	if err == nil {
		t.Fatal("expected error when ancestor limit exceeded")
	}
}

func TestValidateDAG_StoreNil(t *testing.T) {
	payload := &Payload{Jti: "j1", Pred: []string{}, Iat: time.Now().Unix()}
	err := ValidateDAG(payload, nil, DefaultDAGConfig())
	if err == nil {
		t.Fatal("expected error when store is nil")
	}
}

func TestValidateDAG_TemporalOrdering(t *testing.T) {
	store := NewMemoryLedger()
	now := time.Now().Unix()
	_, _ = store.Append("jws1", &Payload{Jti: "jti-1", Wid: "wf", Pred: []string{}, Iat: now})
	// child has iat after pred: valid
	payload := &Payload{Jti: "jti-2", Wid: "wf", Pred: []string{"jti-1"}, Iat: now + 100}
	err := ValidateDAG(payload, store, DAGConfig{ClockSkewTolerance: 30, MaxAncestorLimit: 10000})
	if err != nil {
		t.Fatal(err)
	}
	// pred.iat >= child.iat + skew: pred at now+50, child at now+10, skew 30 => 50 >= 40 => invalid
	_, _ = store.Append("jws2", &Payload{Jti: "jti-1b", Wid: "wf", Pred: []string{}, Iat: now + 50})
	payload2 := &Payload{Jti: "jti-2b", Wid: "wf", Pred: []string{"jti-1b"}, Iat: now + 10}
	err = ValidateDAG(payload2, store, DAGConfig{ClockSkewTolerance: 30, MaxAncestorLimit: 10000})
	if err == nil {
		t.Fatal("expected error when predecessor not earlier than child")
	}
}

func TestValidateDAG_DirectCycle(t *testing.T) {
	// pred contains own jti (direct self-reference) -> predecessor not found
	store := NewMemoryLedger()
	now := time.Now().Unix()
	payload := &Payload{Jti: "jti-self", Wid: "wf", Pred: []string{"jti-self"}, Iat: now}
	err := ValidateDAG(payload, store, DefaultDAGConfig())
	if err == nil {
		t.Fatal("expected error for direct cycle (pred contains self)")
	}
}

func TestValidateDAG_hasCycle_visitedContinue(t *testing.T) {
	// pred has duplicate predecessor ID so we hit "if _, ok := visited[predID]; ok { continue }"
	store := NewMemoryLedger()
	now := time.Now().Unix()
	_, _ = store.Append("jws1", &Payload{Jti: "jti-a", Wid: "wf", Pred: []string{}, Iat: now - 10})
	payload := &Payload{Jti: "jti-b", Wid: "wf", Pred: []string{"jti-a", "jti-a"}, Iat: now}
	err := ValidateDAG(payload, store, DefaultDAGConfig())
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateDAG_WorkflowMismatch(t *testing.T) {
	store := NewMemoryLedger()
	now := time.Now().Unix()
	_, _ = store.Append("jws1", &Payload{Jti: "jti-wf1", Wid: "wf-1", Pred: []string{}, Iat: now - 10})
	_, _ = store.Append("jws2", &Payload{Jti: "jti-nowid", Pred: []string{}, Iat: now - 10})

	// Parent in another workflow.
	payload := &Payload{Jti: "jti-wf2", Wid: "wf-2", Pred: []string{"jti-wf1"}, Iat: now}
	if err := ValidateDAG(payload, store, DefaultDAGConfig()); !errors.Is(err, ErrWorkflowMismatch) {
		t.Fatalf("expected ErrWorkflowMismatch, got %v", err)
	}
	// Parent without wid under a child with wid.
	payload = &Payload{Jti: "jti-wf2b", Wid: "wf-2", Pred: []string{"jti-nowid"}, Iat: now}
	if err := ValidateDAG(payload, store, DefaultDAGConfig()); !errors.Is(err, ErrWorkflowMismatch) {
		t.Fatalf("expected ErrWorkflowMismatch for parent without wid, got %v", err)
	}
	// Deployment policy permits cross-workflow parents.
	cfg := DefaultDAGConfig()
	cfg.AllowCrossWorkflow = true
	payload = &Payload{Jti: "jti-wf2c", Wid: "wf-2", Pred: []string{"jti-wf1"}, Iat: now}
	if err := ValidateDAG(payload, store, cfg); err != nil {
		t.Fatalf("expected success with AllowCrossWorkflow, got %v", err)
	}
	// A child without wid is not subject to the rule.
	payload = &Payload{Jti: "jti-unscoped", Pred: []string{"jti-wf1"}, Iat: now}
	if err := ValidateDAG(payload, store, DefaultDAGConfig()); err != nil {
		t.Fatalf("expected success for child without wid, got %v", err)
	}
}
