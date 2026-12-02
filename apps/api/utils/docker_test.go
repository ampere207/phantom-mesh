package utils

import (
	"errors"
	"sort"
	"testing"
)

func TestMergeEnv(t *testing.T) {
	got := mergeEnv([]string{"A=1", "B=2", "PATH=/bin"}, map[string]string{"B": "3", "C": "4"})
	sort.Strings(got)
	want := []string{"A=1", "B=3", "C=4", "PATH=/bin"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("mergeEnv = %v, want %v", got, want)
		}
	}
}

func TestIsPortConflict(t *testing.T) {
	if !IsPortConflict(errors.New("Bind for 0.0.0.0:20000 failed: port is already allocated")) {
		t.Fatal("expected port conflict")
	}
	if IsPortConflict(errors.New("no such image")) {
		t.Fatal("unexpected port conflict")
	}
}

func TestShortID(t *testing.T) {
	if ShortID("abc") != "abc" || ShortID("0123456789abcdef") != "0123456789ab" {
		t.Fatal("ShortID mismatch")
	}
}
