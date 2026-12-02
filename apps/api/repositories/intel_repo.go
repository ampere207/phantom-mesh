package repositories

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/phantommesh/api/models"
)

// IntelRepository serves aggregate threat-intelligence queries and stores
// per-session attacker fingerprints.
type IntelRepository struct {
	pool *pgxpool.Pool
}

func NewIntelRepository(pool *pgxpool.Pool) *IntelRepository {
	return &IntelRepository{pool: pool}
}

// UpsertFingerprint stores the latest fingerprint profile of a session.
func (r *IntelRepository) UpsertFingerprint(ctx context.Context, fp *models.AttackerFingerprint) error {
	if fp.TTPs == nil {
		fp.TTPs = []string{}
	}
	if fp.Capabilities == nil {
		fp.Capabilities = []string{}
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO attacker_fingerprints (
			session_id, attacker_ip, fingerprint, sophistication, threat_score,
			os_guess, tool_guess, ttps, capabilities, is_automated, is_known_actor,
			actor_cluster, risk_level, computed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (session_id) DO UPDATE SET
			attacker_ip = EXCLUDED.attacker_ip, fingerprint = EXCLUDED.fingerprint,
			sophistication = EXCLUDED.sophistication, threat_score = EXCLUDED.threat_score,
			os_guess = EXCLUDED.os_guess, tool_guess = EXCLUDED.tool_guess,
			ttps = EXCLUDED.ttps, capabilities = EXCLUDED.capabilities,
			is_automated = EXCLUDED.is_automated, is_known_actor = EXCLUDED.is_known_actor,
			actor_cluster = EXCLUDED.actor_cluster, risk_level = EXCLUDED.risk_level,
			computed_at = EXCLUDED.computed_at`,
		fp.SessionID, fp.AttackerIP, fp.Fingerprint, fp.Sophistication, fp.ThreatScore,
		fp.OSGuess, fp.ToolGuess, fp.TTPs, fp.Capabilities, fp.IsAutomated, fp.IsKnownActor,
		fp.ActorCluster, fp.RiskLevel, fp.ComputedAt,
	)
	return err
}

// FingerprintSeenElsewhere reports whether another IP produced the same fingerprint.
func (r *IntelRepository) FingerprintSeenElsewhere(ctx context.Context, fingerprint, ip string) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM sessions WHERE fingerprint = $1 AND attacker_ip <> $2)`,
		fingerprint, ip).Scan(&exists)
	return exists, err
}

// Summary builds the full intelligence overview.
func (r *IntelRepository) Summary(ctx context.Context) (*models.IntelligenceSummary, error) {
	s := &models.IntelligenceSummary{GeneratedAt: time.Now().UTC()}

	if err := r.pool.QueryRow(ctx, `
		SELECT COUNT(DISTINCT attacker_ip), COUNT(*), COUNT(*) FILTER (WHERE status = 'active')
		FROM sessions`).Scan(&s.UniqueAttackers, &s.TotalSessions, &s.ActiveSessions); err != nil {
		return nil, fmt.Errorf("session totals: %w", err)
	}
	if err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM telemetry_events`).Scan(&s.TotalEvents); err != nil {
		return nil, fmt.Errorf("event totals: %w", err)
	}
	if err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM alerts WHERE NOT is_resolved`).Scan(&s.OpenAlerts); err != nil {
		return nil, fmt.Errorf("alert totals: %w", err)
	}

	var err error
	if s.Sophistication, err = r.labelCounts(ctx, `
		SELECT COALESCE(NULLIF(sophistication, ''), 'unclassified'), COUNT(*)
		FROM sessions GROUP BY 1 ORDER BY 2 DESC`); err != nil {
		return nil, err
	}
	if s.EventTypes, err = r.labelCounts(ctx, `
		SELECT event_type, COUNT(*) FROM telemetry_events GROUP BY 1 ORDER BY 2 DESC LIMIT 12`); err != nil {
		return nil, err
	}
	if s.TopCommands, err = r.labelCounts(ctx, `
		SELECT LEFT(command, 200), COUNT(*) FROM telemetry_events
		WHERE command <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 15`); err != nil {
		return nil, err
	}

	// MITRE ATT&CK techniques.
	rows, err := r.pool.Query(ctx, `
		SELECT mitre_technique, MAX(mitre_tactic), COUNT(*) FROM telemetry_events
		WHERE mitre_technique <> '' GROUP BY 1 ORDER BY 3 DESC LIMIT 25`)
	if err != nil {
		return nil, fmt.Errorf("techniques: %w", err)
	}
	s.Techniques = []models.TechniqueCount{}
	for rows.Next() {
		var t models.TechniqueCount
		if err := rows.Scan(&t.Technique, &t.Tactic, &t.Count); err != nil {
			rows.Close()
			return nil, err
		}
		s.Techniques = append(s.Techniques, t)
	}
	rows.Close()

	if s.TopAttackers, err = r.TopAttackers(ctx, 15); err != nil {
		return nil, err
	}

	// Fingerprint clusters: identical behavior observed from more than one session.
	rows, err = r.pool.Query(ctx, `
		SELECT fingerprint, MAX(sophistication), COUNT(*),
			ARRAY_AGG(DISTINCT attacker_ip), MAX(threat_score)
		FROM sessions WHERE fingerprint <> ''
		GROUP BY fingerprint HAVING COUNT(*) > 1
		ORDER BY COUNT(DISTINCT attacker_ip) DESC, COUNT(*) DESC LIMIT 15`)
	if err != nil {
		return nil, fmt.Errorf("clusters: %w", err)
	}
	s.Clusters = []models.FingerprintCluster{}
	for rows.Next() {
		var c models.FingerprintCluster
		if err := rows.Scan(&c.Fingerprint, &c.Sophistication, &c.Sessions, &c.IPs, &c.MaxThreatScore); err != nil {
			rows.Close()
			return nil, err
		}
		s.Clusters = append(s.Clusters, c)
	}
	rows.Close()

	// Most-tried credentials.
	rows, err = r.pool.Query(ctx, `
		SELECT username, password, COUNT(*) FROM telemetry_events
		WHERE event_type = 'authentication' AND (username <> '' OR password <> '')
		GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 15`)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	s.TopCredentials = []models.CredentialCount{}
	for rows.Next() {
		var c models.CredentialCount
		if err := rows.Scan(&c.Username, &c.Password, &c.Count); err != nil {
			rows.Close()
			return nil, err
		}
		s.TopCredentials = append(s.TopCredentials, c)
	}
	rows.Close()

	return s, nil
}

// TopAttackers ranks source IPs by their highest threat score.
func (r *IntelRepository) TopAttackers(ctx context.Context, limit int) ([]models.AttackerProfile, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT attacker_ip, COUNT(*), COALESCE(SUM(event_count), 0), MAX(threat_score),
			COALESCE((ARRAY_AGG(sophistication ORDER BY threat_score DESC))[1], ''),
			MAX(geo_country), MAX(asn_org), COUNT(DISTINCT honeypot_id),
			MIN(started_at), MAX(last_activity_at)
		FROM sessions
		GROUP BY attacker_ip
		ORDER BY MAX(threat_score) DESC, COUNT(*) DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("top attackers: %w", err)
	}
	defer rows.Close()
	out := []models.AttackerProfile{}
	for rows.Next() {
		var a models.AttackerProfile
		if err := rows.Scan(&a.IP, &a.Sessions, &a.Events, &a.MaxThreatScore, &a.Sophistication,
			&a.Country, &a.ASNOrg, &a.Honeypots, &a.FirstSeen, &a.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// TechniquesForIPs returns the distinct ATT&CK techniques each IP was seen using.
func (r *IntelRepository) TechniquesForIPs(ctx context.Context) (map[string][]models.TechniqueCount, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT attacker_ip, mitre_technique, MAX(mitre_tactic), COUNT(*)
		FROM telemetry_events
		WHERE mitre_technique <> '' AND attacker_ip <> ''
		GROUP BY 1, 2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]models.TechniqueCount{}
	for rows.Next() {
		var ip string
		var t models.TechniqueCount
		if err := rows.Scan(&ip, &t.Technique, &t.Tactic, &t.Count); err != nil {
			return nil, err
		}
		out[ip] = append(out[ip], t)
	}
	return out, rows.Err()
}

func (r *IntelRepository) labelCounts(ctx context.Context, query string) ([]models.LabelCount, error) {
	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("aggregate query: %w", err)
	}
	defer rows.Close()
	out := []models.LabelCount{}
	for rows.Next() {
		var lc models.LabelCount
		if err := rows.Scan(&lc.Label, &lc.Count); err != nil {
			return nil, err
		}
		out = append(out, lc)
	}
	return out, rows.Err()
}
