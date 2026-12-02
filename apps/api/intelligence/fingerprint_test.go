package intelligence

import (
	"testing"

	"github.com/phantommesh/api/models"
)

func ev(t models.EventType, cmd string) *models.TelemetryEvent {
	return &models.TelemetryEvent{EventType: t, Command: cmd}
}

func TestComputeHashDeterministicAcrossIPs(t *testing.T) {
	f := NewFingerprinter()
	events := []*models.TelemetryEvent{ev(models.EventTypeCommand, "uname -a"), ev(models.EventTypeCommand, "wget x")}
	a := f.ComputeHash(&models.Session{AttackerIP: "1.1.1.1", Protocol: "ssh", ClientVersion: "SSH-2.0-Go"}, events)
	b := f.ComputeHash(&models.Session{AttackerIP: "2.2.2.2", Protocol: "ssh", ClientVersion: "SSH-2.0-Go"}, events)
	if a != b {
		t.Fatal("same behavior from different IPs must hash identically")
	}
}

func TestClassifyAttacker(t *testing.T) {
	f := NewFingerprinter()
	var brute []*models.TelemetryEvent
	for i := 0; i < 12; i++ {
		brute = append(brute, ev(models.EventTypeAuthentication, ""))
	}
	if got := f.ClassifyAttacker(&models.Session{Protocol: "ssh"}, brute); got != SophBruteForcer {
		t.Errorf("brute force classified as %s", got)
	}
	if got := f.ClassifyAttacker(&models.Session{UserAgent: "Mozilla/5.0 zgrab/0.x"}, nil); got != SophScanner {
		t.Errorf("zgrab classified as %s", got)
	}
	if got := f.ClassifyAttacker(&models.Session{}, []*models.TelemetryEvent{ev(models.EventTypeCommand, "id")}); got != SophInteractive {
		t.Errorf("interactive classified as %s", got)
	}
}

func TestThreatScoreCapped(t *testing.T) {
	f := NewFingerprinter()
	var events []*models.TelemetryEvent
	for i := 0; i < 20; i++ {
		events = append(events, &models.TelemetryEvent{EventType: models.EventTypeFileDownload, Severity: models.SeverityCritical})
	}
	if s := f.CalculateThreatScore(&models.Session{}, events); s != 100 {
		t.Fatalf("score = %d, want 100", s)
	}
}

func TestComputeHashEmptyWithoutSignal(t *testing.T) {
	f := NewFingerprinter()
	if h := f.ComputeHash(&models.Session{Protocol: "ssh"}, []*models.TelemetryEvent{ev(models.EventTypeAuthentication, "")}); h != "" {
		t.Fatalf("expected empty fingerprint, got %s", h)
	}
}
