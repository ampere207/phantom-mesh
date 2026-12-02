package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/phantommesh/api/core/config"
	"github.com/phantommesh/api/intelligence"
	"github.com/phantommesh/api/models"
	"github.com/phantommesh/api/repositories"
)

// AlertEngine turns enriched events into threat alerts. Each alert is stored,
// pushed to the live feed, and optionally sent to a webhook (Slack-compatible).
type AlertEngine struct {
	cfg       config.AlertConfig
	repo      *repositories.AlertRepository
	intel     *repositories.IntelRepository
	publisher *Publisher
	log       *zap.Logger
	http      *http.Client
}

func NewAlertEngine(cfg config.AlertConfig, repo *repositories.AlertRepository, intel *repositories.IntelRepository, publisher *Publisher, log *zap.Logger) *AlertEngine {
	return &AlertEngine{
		cfg:       cfg,
		repo:      repo,
		intel:     intel,
		publisher: publisher,
		log:       log,
		http:      &http.Client{Timeout: 5 * time.Second},
	}
}

// alertCandidate is a rule match before de-duplication.
type alertCandidate struct {
	title, description string
	severity           models.Severity
	tactic, technique  string
}

// Evaluate applies the alert rules to one event. prevScore is the session's
// threat score before this event was processed. session may be nil.
func (a *AlertEngine) Evaluate(ctx context.Context, event *models.TelemetryEvent, session *models.Session, prevScore int) []*models.Alert {
	var cands []alertCandidate
	ip := event.AttackerIP

	switch event.EventType {
	case models.EventTypeAuthentication:
		if event.AuthSuccess != nil && *event.AuthSuccess {
			cands = append(cands, alertCandidate{
				title:       "Successful login to honeypot",
				description: fmt.Sprintf("%s logged in as %q. The attacker now believes they control a real host.", ip, event.Username),
				severity:    models.SeverityHigh, tactic: "Initial Access", technique: "T1078",
			})
		}
	case models.EventTypeFileDownload:
		cands = append(cands, alertCandidate{
			title:       "Malware or tool download",
			description: fmt.Sprintf("%s attempted to download %s onto the honeypot.", ip, orUnknown(event.FilePath)),
			severity:    models.SeverityCritical, tactic: "Command and Control", technique: "T1105",
		})
	case models.EventTypePortScan:
		cands = append(cands, alertCandidate{
			title:       "Port scan detected",
			description: fmt.Sprintf("%s is scanning the deception network.", ip),
			severity:    models.SeverityMedium, tactic: "Reconnaissance", technique: "T1046",
		})
	case models.EventTypeCommand:
		switch {
		case event.Severity == models.SeverityCritical:
			cands = append(cands, alertCandidate{
				title:       fmt.Sprintf("Critical command executed (%s)", event.MITRETech),
				description: fmt.Sprintf("%s ran: %s", ip, truncateStr(event.Command, 300)),
				severity:    models.SeverityCritical, tactic: event.MITRETactic, technique: event.MITRETech,
			})
		case event.MITRETactic == "Persistence":
			cands = append(cands, alertCandidate{
				title:       fmt.Sprintf("Persistence attempt (%s)", event.MITRETech),
				description: fmt.Sprintf("%s tried to establish persistence: %s", ip, truncateStr(event.Command, 300)),
				severity:    models.SeverityHigh, tactic: event.MITRETactic, technique: event.MITRETech,
			})
		case event.MITRETactic == "Credential Access":
			cands = append(cands, alertCandidate{
				title:       "Credential file access",
				description: fmt.Sprintf("%s read credential material: %s", ip, truncateStr(event.Command, 300)),
				severity:    models.SeverityHigh, tactic: event.MITRETactic, technique: event.MITRETech,
			})
		}
	}

	if session != nil {
		if session.Sophistication == intelligence.SophBruteForcer {
			cands = append(cands, alertCandidate{
				title:       "Brute-force campaign",
				description: fmt.Sprintf("%s is brute-forcing credentials (%d events in session).", ip, session.EventCount),
				severity:    models.SeverityMedium, tactic: "Credential Access", technique: "T1110",
			})
		}
		if prevScore < 80 && session.ThreatScore >= 80 {
			cands = append(cands, alertCandidate{
				title:       "High-risk attacker",
				description: fmt.Sprintf("Threat score for %s reached %d/100 (%s).", ip, session.ThreatScore, session.Sophistication),
				severity:    models.SeverityHigh,
			})
		}
		if session.Fingerprint != "" && session.EventCount >= 3 && a.intel != nil {
			if seen, err := a.intel.FingerprintSeenElsewhere(ctx, session.Fingerprint, ip); err == nil && seen {
				cands = append(cands, alertCandidate{
					title:       "Known actor fingerprint from new IP",
					description: fmt.Sprintf("%s behaves identically to previously seen attackers (fingerprint %s…) — likely the same tool or operator rotating IPs.", ip, session.Fingerprint[:12]),
					severity:    models.SeverityMedium,
				})
			}
		}
	}

	var raised []*models.Alert
	for _, c := range cands {
		if alert := a.raise(ctx, event, session, c); alert != nil {
			raised = append(raised, alert)
		}
	}
	return raised
}

// raise stores and broadcasts an alert unless an identical one fired recently.
func (a *AlertEngine) raise(ctx context.Context, event *models.TelemetryEvent, session *models.Session, c alertCandidate) *models.Alert {
	sessionID := uuid.Nil
	if session != nil {
		sessionID = session.ID
	}

	dup, err := a.repo.RecentlyRaised(ctx, sessionID, event.HoneypotID, c.title, a.cfg.DedupWindow)
	if err != nil {
		a.log.Warn("alert dedup check failed", zap.Error(err))
		return nil
	}
	if dup {
		return nil
	}

	alert := &models.Alert{
		ID:          uuid.New(),
		SessionID:   sessionID,
		HoneypotID:  event.HoneypotID,
		Title:       c.title,
		Description: c.description,
		Severity:    c.severity,
		EventIDs:    []uuid.UUID{event.ID},
		MITRETactic: c.tactic,
		MITRETech:   c.technique,
		CreatedAt:   time.Now().UTC(),
	}
	if err := a.repo.Insert(ctx, alert); err != nil {
		a.log.Error("failed to store alert", zap.Error(err))
		return nil
	}

	a.log.Info("alert raised", zap.String("title", alert.Title), zap.String("severity", string(alert.Severity)))
	if err := a.publisher.PublishAlert(ctx, alert); err != nil {
		a.log.Warn("failed to publish alert", zap.Error(err))
	}
	if a.cfg.WebhookURL != "" && severityRank(alert.Severity) >= severityRank(models.Severity(a.cfg.MinSeverity)) {
		go a.notify(alert, event.AttackerIP)
	}
	return alert
}

// notify posts the alert to the configured webhook. The "text" field makes the
// payload render directly in Slack / Mattermost / Teams incoming webhooks.
func (a *AlertEngine) notify(alert *models.Alert, ip string) {
	payload := map[string]interface{}{
		"text":        fmt.Sprintf("[PhantomMesh] %s alert: %s — %s", alert.Severity, alert.Title, alert.Description),
		"alert":       alert,
		"attacker_ip": ip,
	}
	body, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		a.log.Warn("alert webhook request invalid", zap.Error(err))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		a.log.Warn("alert webhook failed", zap.Error(err))
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		a.log.Warn("alert webhook rejected", zap.Int("status", resp.StatusCode))
	}
}

func severityRank(s models.Severity) int {
	switch s {
	case models.SeverityCritical:
		return 4
	case models.SeverityHigh:
		return 3
	case models.SeverityMedium:
		return 2
	case models.SeverityLow:
		return 1
	default:
		return 0
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown file"
	}
	return s
}

func truncateStr(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
