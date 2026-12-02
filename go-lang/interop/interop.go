// Package interop runs the shared cross-implementation checks: it signs claim sets
// handed in as JSON and verifies tokens with the context of the shared test
// vectors (rust/vectors/ect-vectors.json), reporting the result as the
// vectors' error codes. Used by cmd/interop and interop/run.sh.
package interop

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/XORwell/ect-refimpl/go-lang/ect"
	"github.com/go-jose/go-jose/v4"
)

// JWK is a JSON Web Key with the two non-standard members the vectors use:
// "sub" (workload identity the key is bound to) and "revoked".
type JWK struct {
	Kid     string `json:"kid"`
	Sub     string `json:"sub,omitempty"`
	Revoked bool   `json:"revoked,omitempty"`
	raw     json.RawMessage
}

// JWKS is a set of JWKs.
type JWKS struct {
	Keys []json.RawMessage `json:"keys"`
}

// TimeProfile is "live" (now) or "archival" (recorded_at).
type TimeProfile struct {
	Profile    string `json:"profile"`
	Now        int64  `json:"now"`
	RecordedAt int64  `json:"recorded_at"`
}

// Context is the verification context of one case.
type Context struct {
	Audience    string      `json:"audience"`
	Time        TimeProfile `json:"time"`
	Skew        int64       `json:"skew"`
	MaxIATAge   int64       `json:"max_iat_age"`
	PriorTokens []string    `json:"prior_tokens"`
	PriorNow    int64       `json:"prior_now"`
	// PriorRecordedAt, if present, has one entry per prior token: the time the
	// ledger recorded it. Each prior token is then verified at its own
	// recording time (archival verification of a ledger, as in the draft's L3
	// ledger verification), not at PriorNow. Without it, all prior tokens are
	// verified at PriorNow, which only works for ledgers shorter than the
	// maximum "iat" age.
	PriorRecordedAt []int64 `json:"prior_recorded_at,omitempty"`
}

// Case is one token to verify.
type Case struct {
	Name    string  `json:"name"`
	Token   string  `json:"token"`
	Context Context `json:"context"`
}

// VerifyRequest has the shape of the vector file (extra members are ignored).
type VerifyRequest struct {
	JWKS  JWKS   `json:"jwks"`
	Cases []Case `json:"cases"`
}

// SignItem is one claim set to sign with the private key kid.
type SignItem struct {
	Name   string          `json:"name"`
	Kid    string          `json:"kid"`
	Claims json.RawMessage `json:"claims"`
}

// SignRequest lists private keys and claim sets.
type SignRequest struct {
	PrivateJWKS JWKS       `json:"private_jwks"`
	Items       []SignItem `json:"items"`
}

type keyInfo struct {
	pub     *ecdsa.PublicKey
	sub     string
	revoked bool
}

func parseKeys(set JWKS) (map[string]keyInfo, map[string]*ecdsa.PrivateKey, error) {
	pubs := map[string]keyInfo{}
	privs := map[string]*ecdsa.PrivateKey{}
	for _, raw := range set.Keys {
		var meta JWK
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, nil, err
		}
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil {
			return nil, nil, fmt.Errorf("jwk %s: %w", meta.Kid, err)
		}
		switch key := k.Key.(type) {
		case *ecdsa.PrivateKey:
			privs[meta.Kid] = key
			pubs[meta.Kid] = keyInfo{pub: &key.PublicKey, sub: meta.Sub, revoked: meta.Revoked}
		case *ecdsa.PublicKey:
			pubs[meta.Kid] = keyInfo{pub: key, sub: meta.Sub, revoked: meta.Revoked}
		default:
			return nil, nil, fmt.Errorf("jwk %s: not an EC key", meta.Kid)
		}
	}
	return pubs, privs, nil
}

func options(keys map[string]keyInfo, audience string, now, skew, maxAge int64, store ect.ECTStore) ect.VerifyOptions {
	o := ect.DefaultVerifyOptions()
	o.VerifierID = audience
	o.ResolveKey = func(kid string) (*ecdsa.PublicKey, error) {
		if k, ok := keys[kid]; ok {
			return k.pub, nil
		}
		return nil, nil
	}
	o.ResolveSubject = func(kid string) string { return keys[kid].sub }
	o.IsRevoked = func(kid string) bool { return keys[kid].revoked }
	o.Now = time.Unix(now, 0)
	o.IATMaxAge = time.Duration(maxAge) * time.Second
	o.IATMaxFuture = time.Duration(skew) * time.Second
	o.ValidateUUIDs = true
	o.Store = store
	o.DAG.ClockSkewTolerance = int(skew)
	return o
}

// Code maps an error of this implementation to the vectors' error codes.
func Code(err error) string {
	switch {
	case err == nil:
		return "valid"
	case errors.Is(err, ect.ErrInvalidTyp):
		return "bad_typ"
	case errors.Is(err, ect.ErrProhibitedAlg),
		strings.Contains(err.Error(), "unexpected signature algorithm"):
		return "alg_not_allowed"
	case errors.Is(err, ect.ErrUnknownKey):
		return "unknown_kid"
	case strings.Contains(err.Error(), "invalid signature"):
		return "bad_signature"
	case errors.Is(err, ect.ErrKeyRevoked):
		return "key_revoked"
	case errors.Is(err, ect.ErrKeySubjectMismatch), errors.Is(err, ect.ErrWITSubjectMismatch):
		return "issuer_mismatch"
	case errors.Is(err, ect.ErrAudienceMismatch):
		return "wrong_audience"
	case errors.Is(err, ect.ErrExpired):
		return "expired"
	case errors.Is(err, ect.ErrIATTooOld):
		return "iat_too_old"
	case errors.Is(err, ect.ErrIATInFuture):
		return "iat_in_future"
	case errors.Is(err, ect.ErrDuplicateJTI):
		return "duplicate_jti"
	case errors.Is(err, ect.ErrUnknownPredecessor):
		return "unknown_parent"
	case errors.Is(err, ect.ErrPredecessorTime):
		return "parent_in_future"
	case errors.Is(err, ect.ErrWorkflowMismatch):
		return "workflow_mismatch"
	case errors.Is(err, ect.ErrCycle):
		return "cycle"
	case errors.Is(err, ect.ErrMissingClaims), errors.Is(err, ect.ErrHashFormat),
		errors.Is(err, ect.ErrExtSize), errors.Is(err, ect.ErrExtDepth),
		errors.Is(err, ect.ErrInvalidJTI), errors.Is(err, ect.ErrInvalidWID),
		errors.Is(err, ect.ErrPredLength), errors.Is(err, ect.ErrExecStatus),
		errors.Is(err, ect.ErrStatusOutHash):
		return "bad_claim"
	case errors.Is(err, ect.ErrMissingKid):
		return "malformed"
	}
	var jsonErr *json.UnmarshalTypeError
	if errors.As(err, &jsonErr) {
		return "bad_claim"
	}
	return "error: " + err.Error()
}

// Verify runs every case and returns name -> code.
func Verify(req VerifyRequest) (map[string]string, error) {
	keys, _, err := parseKeys(req.JWKS)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, c := range req.Cases {
		ctx := c.Context
		if ctx.PriorRecordedAt != nil && len(ctx.PriorRecordedAt) != len(ctx.PriorTokens) {
			return nil, fmt.Errorf("case %s: %d prior_recorded_at values for %d prior tokens",
				c.Name, len(ctx.PriorRecordedAt), len(ctx.PriorTokens))
		}
		store := ect.NewMemoryLedger()
		for i, prior := range ctx.PriorTokens {
			priorNow := ctx.PriorNow
			if ctx.PriorRecordedAt != nil {
				priorNow = ctx.PriorRecordedAt[i]
			}
			p, err := ect.Verify(prior, options(keys, ctx.Audience, priorNow, ctx.Skew, ctx.MaxIATAge, store))
			if err != nil {
				return nil, fmt.Errorf("case %s: prior token rejected: %w", c.Name, err)
			}
			if _, err := store.Append(prior, p.Payload); err != nil {
				return nil, err
			}
		}
		// This implementation has only the live time profile; an archival case is
		// checked live at its recording time, which gives the same result.
		now := ctx.Time.Now
		if ctx.Time.Profile == "archival" {
			now = ctx.Time.RecordedAt
		}
		_, err := ect.Verify(c.Token, options(keys, ctx.Audience, now, ctx.Skew, ctx.MaxIATAge, store))
		out[c.Name] = Code(err)
	}
	return out, nil
}

// Sign signs every item with ect.Create and returns name -> token.
func Sign(req SignRequest) (map[string]string, error) {
	_, privs, err := parseKeys(req.PrivateJWKS)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, it := range req.Items {
		key, ok := privs[it.Kid]
		if !ok {
			return nil, fmt.Errorf("item %s: no private key %s", it.Name, it.Kid)
		}
		var p ect.Payload
		if err := json.Unmarshal(it.Claims, &p); err != nil {
			return nil, fmt.Errorf("item %s: %w", it.Name, err)
		}
		opts := ect.DefaultCreateOptions()
		opts.KeyID = it.Kid
		opts.ValidateUUIDs = true
		tok, err := ect.Create(&p, key, opts)
		if err != nil {
			return nil, fmt.Errorf("item %s: %w", it.Name, err)
		}
		out[it.Name] = tok
	}
	return out, nil
}
