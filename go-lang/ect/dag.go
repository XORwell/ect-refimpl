package ect

import (
	"errors"
	"fmt"
)

// DefaultClockSkewTolerance is the recommended clock skew between agents (Section 6.2).
const DefaultClockSkewTolerance = 30 // seconds

// DefaultMaxAncestorLimit is the recommended max ancestor traversal for cycle detection (Section 6.3).
const DefaultMaxAncestorLimit = 10000

// ECTStore provides lookup of ECTs by task ID (and optionally workflow ID) for DAG validation.
// Implemented by ledger or in-memory cache of verified parent ECTs.
type ECTStore interface {
	// GetByTid returns the payload for the given task ID, or nil if not found.
	GetByTid(tid string) *Payload
	// Contains returns true if (tid, wid) already exists. wid may be empty for global scope.
	Contains(tid, wid string) bool
}

// DAGConfig holds parameters for DAG validation.
type DAGConfig struct {
	ClockSkewTolerance int // seconds; recommended 30
	MaxAncestorLimit   int // recommended 10000
	MaxPredLength      int // max pred length (0 = no limit; recommended 100)
	// AllowCrossWorkflow is the deployment policy that permits predecessors from
	// another workflow (draft "Workflow Consistency"). Off by default: when the
	// ECT carries wid, a predecessor whose wid differs (or is absent) is rejected.
	AllowCrossWorkflow bool
}

// DefaultDAGConfig returns recommended defaults.
func DefaultDAGConfig() DAGConfig {
	return DAGConfig{
		ClockSkewTolerance: DefaultClockSkewTolerance,
		MaxAncestorLimit:   DefaultMaxAncestorLimit,
		MaxPredLength:      DefaultMaxPredLength,
	}
}

// RawStore is implemented by stores that keep the tokens they recorded. It lets
// DAG step 1 tell a repeated presentation of a recorded ECT from a different
// ECT with the same jti.
type RawStore interface {
	// GetRaw returns the recorded token for the task ID, or "".
	GetRaw(tid string) string
}

// ValidateDAG runs the DAG validation rules for an ECT whose token is not at
// hand. An ECT whose jti is already in the store is then always rejected.
func ValidateDAG(ect *Payload, store ECTStore, cfg DAGConfig) error {
	_, err := ValidateDAGToken(ect, "", store, cfg)
	return err
}

// ValidateDAGToken runs the draft's DAG validation rules: uniqueness, parent
// existence, temporal ordering, workflow consistency, acyclicity. raw is the
// token being validated. known is true when the store already holds that very
// token (a repeated presentation): it is accepted and must not be recorded again.
func ValidateDAGToken(ect *Payload, raw string, store ECTStore, cfg DAGConfig) (known bool, err error) {
	if store == nil {
		return false, errors.New("ect: ECTStore required for DAG validation")
	}
	if cfg.ClockSkewTolerance <= 0 {
		cfg.ClockSkewTolerance = DefaultClockSkewTolerance
	}
	if cfg.MaxAncestorLimit <= 0 {
		cfg.MaxAncestorLimit = DefaultMaxAncestorLimit
	}
	if cfg.MaxPredLength > 0 && len(ect.Pred) > cfg.MaxPredLength {
		return false, ErrPredLength
	}

	// 1. Task ID uniqueness across the store, whatever the wid. The same token
	// again is a repeated presentation; another ECT with this jti is rejected.
	if store.GetByTid(ect.Jti) != nil {
		if rs, ok := store.(RawStore); ok && raw != "" && rs.GetRaw(ect.Jti) == raw {
			return true, nil
		}
		return false, fmt.Errorf("%w: %s", ErrDuplicateJTI, ect.Jti)
	}

	// 2. Predecessor Existence, 3. Temporal Ordering and 6. Workflow Consistency
	for _, predID := range ect.Pred {
		pred := store.GetByTid(predID)
		if pred == nil {
			return false, fmt.Errorf("%w: %s", ErrUnknownPredecessor, predID)
		}
		// pred.iat < child.iat + clock_skew_tolerance
		if pred.Iat >= ect.Iat+int64(cfg.ClockSkewTolerance) {
			return false, fmt.Errorf("%w: %s", ErrPredecessorTime, predID)
		}
		if ect.Wid != "" && pred.Wid != ect.Wid && !cfg.AllowCrossWorkflow {
			return false, fmt.Errorf("%w: %s", ErrWorkflowMismatch, predID)
		}
	}

	// 4. Acyclicity (and depth limit)
	visited := make(map[string]struct{})
	if hasCycle(ect.Jti, ect.Pred, store, visited, cfg.MaxAncestorLimit) {
		return false, ErrCycle
	}

	return false, nil
}

// hasCycle returns true if following pred from the given predecessor IDs leads back to targetTid
// or if traversal exceeds maxDepth. visited is mutated.
func hasCycle(targetTid string, predIDs []string, store ECTStore, visited map[string]struct{}, maxDepth int) bool {
	if len(visited) >= maxDepth {
		return true
	}
	for _, predID := range predIDs {
		if predID == targetTid {
			return true
		}
		if _, ok := visited[predID]; ok {
			continue
		}
		visited[predID] = struct{}{}
		pred := store.GetByTid(predID)
		if pred != nil {
			if hasCycle(targetTid, pred.Pred, store, visited, maxDepth) {
				return true
			}
		}
	}
	return false
}
