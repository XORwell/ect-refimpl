package ect

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAudience_MarshalJSON_single(t *testing.T) {
	a := Audience{"single"}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `"single"` {
		t.Errorf("single aud: got %s", string(b))
	}
}

func TestAudience_MarshalJSON_multi(t *testing.T) {
	a := Audience{"a", "b"}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `["a","b"]` {
		t.Errorf("multi aud: got %s", string(b))
	}
}

func TestAudience_UnmarshalJSON_array(t *testing.T) {
	var a Audience
	err := json.Unmarshal([]byte(`["x","y"]`), &a)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 2 || a[0] != "x" || a[1] != "y" {
		t.Errorf("unmarshal array: got %v", a)
	}
}

func TestAudience_UnmarshalJSON_string(t *testing.T) {
	var a Audience
	err := json.Unmarshal([]byte(`"single"`), &a)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 1 || a[0] != "single" {
		t.Errorf("unmarshal string: got %v", a)
	}
}

func TestAudience_UnmarshalJSON_invalid(t *testing.T) {
	var a Audience
	// aud must be string or array; object is invalid
	err := json.Unmarshal([]byte(`{}`), &a)
	if err == nil {
		t.Error("expected error for invalid aud type")
	}
}

func TestPayload_ContainsAudience(t *testing.T) {
	p := &Payload{Aud: []string{"a", "b"}}
	if !p.ContainsAudience("a") {
		t.Error("should contain a")
	}
	if p.ContainsAudience("c") {
		t.Error("should not contain c")
	}
}

func TestPayload_IATTime_ExpTime(t *testing.T) {
	ts := int64(1000000)
	p := &Payload{Iat: ts, Exp: ts + 100}
	if !p.IATTime().Equal(time.Unix(ts, 0)) {
		t.Error("IATTime mismatch")
	}
	if !p.ExpTime().Equal(time.Unix(ts+100, 0)) {
		t.Error("ExpTime mismatch")
	}
}
