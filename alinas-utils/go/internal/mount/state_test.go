package mount

import (
	"crypto/md5"
	"encoding/hex"
	"testing"
)

func TestPyStr(t *testing.T) {
	tests := []struct {
		input interface{}
		want  string
	}{
		{"hello", "hello"},
		{123, "123"},
		{int64(456), "456"},
		{true, "True"},
		{false, "False"},
		{nil, "None"},
		{1.5, "1.5"},
	}
	for _, tt := range tests {
		got := pyStr(tt.input)
		if got != tt.want {
			t.Errorf("pyStr(%v) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestSignState(t *testing.T) {
	state := map[string]interface{}{
		"a": "hello",
		"b": 123,
		"c": []string{"x", "y"},
	}

	// Manually compute: md5("hello" + "123" + "x" + "y")
	h := md5.New()
	h.Write([]byte("hello"))
	h.Write([]byte("123"))
	h.Write([]byte("x"))
	h.Write([]byte("y"))
	expected := hex.EncodeToString(h.Sum(nil))

	got := SignState(state)
	if got != expected {
		t.Errorf("SignState = %q, want %q", got, expected)
	}
}

func TestSignStateWithSignField(t *testing.T) {
	state := map[string]interface{}{
		"a": "hello",
		"sign": "preexisting-sign-value",
	}
	h := md5.New()
	h.Write([]byte("hello"))
	expected := hex.EncodeToString(h.Sum(nil))

	got := SignState(state)
	if got != expected {
		t.Errorf("SignState = %q, want %q (sign field should be excluded)", got, expected)
	}
}

func TestSignStateEmpty(t *testing.T) {
	state := map[string]interface{}{}
	h := md5.New()
	expected := hex.EncodeToString(h.Sum(nil))

	got := SignState(state)
	if got != expected {
		t.Errorf("SignState(empty) = %q, want %q", got, expected)
	}
}
