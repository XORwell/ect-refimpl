// Package ect implements Execution Context Tokens (ECTs) per
// draft-nennemann-wimse-ect-01.
package ect

import "time"

// ECTType is the preferred JOSE typ value for ECTs per -01.
// ECTTypeLegacy is accepted for backward compatibility with -00.
const (
	ECTType       = "exec+jwt"
	ECTTypeLegacy = "wimse-exec+jwt"
	// ECTMediaType is the media type for an ECT in an HTTP message body.
	ECTMediaType = "application/exec+jwt"
)

// Values of the exec_status claim.
const (
	StatusPerformed    = "performed"
	StatusIntended     = "intended"
	StatusNotPerformed = "not_performed"
	StatusUnknown      = "unknown"
)

// Payload holds ECT JWT claims per Section 4.2.
type Payload struct {
	// Standard JWT claims (required unless noted)
	Iss string   `json:"iss"` // REQUIRED: issuer, SPIFFE ID
	Aud Audience `json:"aud"` // REQUIRED
	Iat int64    `json:"iat"` // REQUIRED: NumericDate
	Exp int64    `json:"exp"` // REQUIRED
	Jti string   `json:"jti"` // REQUIRED: UUID

	// Execution context (Section 4.2.2 / exec-claims)
	// Task identity is jti only; no separate "tid" claim per spec.
	Wid     string   `json:"wid,omitempty"` // OPTIONAL: workflow ID, UUID
	ExecAct string   `json:"exec_act"`      // REQUIRED
	Pred    []string `json:"pred"`          // REQUIRED: predecessor jti values (renamed from par in -01)
	// ExecStatus: OPTIONAL. What the issuer knows about whether the task was
	// carried out: performed (also the meaning when absent), intended,
	// not_performed, unknown.
	ExecStatus string `json:"exec_status,omitempty"`
	// Ath: OPTIONAL. base64url SHA-256 of the OAuth access token under which
	// the task was carried out (format of RFC 9449 Section 4.2).
	Ath string `json:"ath,omitempty"`

	// Data integrity (Section 4.2.4)
	InpHash string `json:"inp_hash,omitempty"`
	OutHash string `json:"out_hash,omitempty"`

	// ect_ext: deployment-specific extension claims. The draft defines no
	// members; implementations that do not understand a member ignore it.
	Ext map[string]interface{} `json:"ect_ext,omitempty"`
}

// Audience is aud claim: string or array of strings.
type Audience []string

// MarshalJSON encodes aud as single string if one element, else array.
func (a Audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return marshalJSONString(a[0]), nil
	}
	return marshalJSONStringArray(a), nil
}

// UnmarshalJSON decodes aud from string or array.
func (a *Audience) UnmarshalJSON(data []byte) error {
	return unmarshalAudience(data, a)
}

// ContainsAudience returns true if verifierID is in the audience.
func (p *Payload) ContainsAudience(verifierID string) bool {
	for _, id := range p.Aud {
		if id == verifierID {
			return true
		}
	}
	return false
}

// Performed reports whether the ECT says that the task was carried out
// (exec_status absent or "performed").
func (p *Payload) Performed() bool {
	return p.ExecStatus == "" || p.ExecStatus == StatusPerformed
}

// IATTime returns p.Iat as time.Time.
func (p *Payload) IATTime() time.Time {
	return time.Unix(p.Iat, 0)
}

// ExpTime returns p.Exp as time.Time.
func (p *Payload) ExpTime() time.Time {
	return time.Unix(p.Exp, 0)
}
