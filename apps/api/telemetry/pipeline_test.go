package telemetry

import (
	"encoding/json"
	"testing"
	"time"
)

func TestParseFlexibleTime(t *testing.T) {
	want := time.Date(2026, 12, 2, 10, 15, 0, 0, time.UTC)
	cases := []string{
		`"2026-12-02T10:15:00Z"`,
		`"2026-12-02 10:15:00"`,
		`"2026-12-02 10:15:00.000000"`,
		`1796206500`,
	}
	for _, c := range cases {
		got := parseFlexibleTime(json.RawMessage(c))
		if !got.Equal(want) {
			t.Errorf("parseFlexibleTime(%s) = %v, want %v", c, got, want)
		}
	}
	if !parseFlexibleTime(json.RawMessage(`""`)).IsZero() || !parseFlexibleTime(nil).IsZero() {
		t.Error("empty input should give zero time")
	}
}
