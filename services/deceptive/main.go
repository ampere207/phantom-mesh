package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// PhantomMesh — Fake Admin Panel Deceptive Service
// A convincing internal admin dashboard that captures attacker interactions.

var (
	appName      = getEnv("APP_NAME", "InternalOps Dashboard")
	honeypotID   = getEnv("HONEYPOT_ID", getEnv("PHANTOMMESH_HONEYPOT_ID", ""))
	serviceType  = getEnv("SERVICE_TYPE", "fake_admin")
	apiURL       = getEnv("PHANTOMMESH_API_URL", "http://api:8080")
	ingestToken  = getEnv("PHANTOMMESH_INGEST_TOKEN", "")
	port         = getEnv("PORT", "9090")
	serverBanner = getEnv("SERVER_BANNER", "nginx/1.18.0")
	// Only trust X-Forwarded-For when the service sits behind a proxy you control;
	// otherwise attackers could forge their source address.
	trustProxy = getEnv("TRUST_PROXY", "false") == "true"
	// telemetrySource tells the API which adapter normalizes these events.
	telemetrySource = getEnv("TELEMETRY_SOURCE", defaultSource(serviceType))
)

func defaultSource(st string) string {
	switch st {
	case "custom_api", "api", "saas":
		return "custom_api"
	default:
		return "fake_admin"
	}
}

func main() {
	log.Printf("[%s] Starting %q on port %s", serviceType, appName, port)
	log.Printf("[%s] Honeypot ID: %s", serviceType, honeypotID)
	if honeypotID == "" {
		log.Printf("[%s] WARNING: HONEYPOT_ID not set — the API will reject this service's telemetry", serviceType)
	}
	if ingestToken == "" {
		log.Printf("[%s] WARNING: PHANTOMMESH_INGEST_TOKEN not set — the API will reject this service's telemetry", serviceType)
	}

	mux := http.NewServeMux()

	// Serve the fake admin login page.
	mux.HandleFunc("/", handleRoot)
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/dashboard", handleDashboard)
	mux.HandleFunc("/api/v1/", handleAPIProbe)
	mux.HandleFunc("/admin/", handleAdminProbe)
	mux.HandleFunc("/health", handleHealth)

	server := &http.Server{
		Addr:         ":" + port,
		Handler:      loggingMiddleware(mux),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	log.Printf("[%s] Listening on :%s", serviceType, port)
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("[%s] Fatal: %v", serviceType, err)
	}
}

func handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	shipEvent("http_request", r, nil)
	http.Redirect(w, r, "/login", http.StatusFound)
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		username := r.FormValue("username")
		password := r.FormValue("password")

		extra := map[string]interface{}{
			"username":   username,
			"password":   password,
			"event_type": "login_attempt",
		}
		shipEvent("login_attempt", r, extra)

		// Always reject — deceptive service never grants access.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, loginPageHTML(appName, "Invalid credentials. Please try again."))
		return
	}

	shipEvent("http_request", r, nil)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, loginPageHTML(appName, ""))
}

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	// Always redirect unauthenticated users to login — but log the probe.
	shipEvent("http_request", r, map[string]interface{}{"note": "dashboard probe"})
	http.Redirect(w, r, "/login", http.StatusFound)
}

func handleAPIProbe(w http.ResponseWriter, r *http.Request) {
	extra := map[string]interface{}{
		"event_type": "api_probe",
		"path":       r.URL.Path,
	}
	shipEvent("api_probe", r, extra)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(map[string]string{
		"error":   "UNAUTHORIZED",
		"message": "Authentication required",
	})
}

func handleAdminProbe(w http.ResponseWriter, r *http.Request) {
	shipEvent("http_request", r, map[string]interface{}{"note": "admin path probe"})
	http.Redirect(w, r, "/login", http.StatusFound)
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[%s] %s %s %s", serviceType, r.Method, r.URL.Path, clientIP(r))
		// Look like an ordinary web server, not a Go program.
		w.Header().Set("Server", serverBanner)
		next.ServeHTTP(w, r)
	})
}

// clientIP returns the caller's IP without the port. X-Forwarded-For is honored
// only when TRUST_PROXY=true.
func clientIP(r *http.Request) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	return host
}

// shipEvent sends a telemetry event to the PhantomMesh ingest API.
func shipEvent(eventType string, r *http.Request, extra map[string]interface{}) {
	data := map[string]interface{}{
		"event_type": eventType,
		"client_ip":  clientIP(r),
		"method":     r.Method,
		"path":       r.URL.Path,
		"user_agent": r.UserAgent(),
	}
	for k, v := range extra {
		data[k] = v
	}

	payload := map[string]interface{}{
		"source":      telemetrySource,
		"honeypot_id": honeypotID,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"data":        data,
		"raw":         fmt.Sprintf("%s %s %s", r.Method, r.URL.Path, clientIP(r)),
	}

	body, _ := json.Marshal(payload)
	endpoint := apiURL + "/api/v1/telemetry/ingest"

	go func() {
		for attempt := 0; attempt < 3; attempt++ {
			req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-PhantomMesh-Token", ingestToken)
			resp, err := telemetryClient.Do(req)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode < 500 {
					if resp.StatusCode >= 400 {
						log.Printf("[%s] telemetry rejected: HTTP %d", serviceType, resp.StatusCode)
					}
					return
				}
			} else {
				log.Printf("[%s] telemetry error: %v", serviceType, err)
			}
			time.Sleep(time.Duration(attempt+1) * time.Second)
		}
	}()
}

var telemetryClient = &http.Client{Timeout: 5 * time.Second}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loginPageHTML(appName, errMsg string) string {
	safeName := html.EscapeString(appName)
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="error">%s</div>`, html.EscapeString(errMsg))
	}

	// Visual profiles
	bgColor := "#0f1117"     // Default: Dark
	cardColor := "#1e293b"   // Default: Slate
	accentColor := "#3b82f6" // Default: Blue
	badgeText := "Internal Use Only"

	switch serviceType {
	case "custom_api":
		bgColor = "#0a0a0a"
		cardColor = "#171717"
		accentColor = "#10b981" // Green
		badgeText = "Production API Gateway"
	case "devops":
		bgColor = "#110c1b"
		cardColor = "#1c1427"
		accentColor = "#8b5cf6" // Purple
		badgeText = "DevOps CI/CD Portal"
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>%s — Sign In</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: %s; color: #e2e8f0; min-height: 100vh;
         display: flex; align-items: center; justify-content: center; }
  .container { width: 380px; }
  .logo { text-align: center; margin-bottom: 32px; }
  .logo h1 { font-size: 22px; color: #94a3b8; font-weight: 500; }
  .logo .badge { display: inline-block; background: %s;
                 border: 1px solid #334155; color: #94a3b8;
                 font-size: 11px; padding: 2px 8px; border-radius: 4px;
                 margin-top: 6px; letter-spacing: 1px; text-transform: uppercase; }
  .card { background: %s; border: 1px solid #334155;
          border-radius: 12px; padding: 36px; }
  .card h2 { font-size: 18px; font-weight: 600; margin-bottom: 6px; }
  .card p { color: #64748b; font-size: 14px; margin-bottom: 28px; }
  .field { margin-bottom: 18px; }
  .field label { display: block; font-size: 13px; color: #94a3b8; margin-bottom: 6px; }
  .field input { width: 100%%; padding: 10px 14px;
                 background: %s; border: 1px solid #334155;
                 border-radius: 8px; color: #e2e8f0; font-size: 14px;
                 outline: none; transition: border-color 0.15s; }
  .field input:focus { border-color: %s; }
  .btn { width: 100%%; padding: 11px;
         background: %s; color: white; border: none;
         border-radius: 8px; font-size: 14px; font-weight: 500;
         cursor: pointer; transition: background 0.15s; }
  .btn:hover { filter: brightness(1.1); }
  .error { background: #7f1d1d; border: 1px solid #dc2626;
           border-radius: 8px; padding: 10px 14px;
           font-size: 13px; color: #fca5a5; margin-bottom: 20px; }
  .footer { text-align: center; margin-top: 24px; font-size: 12px; color: #475569; }
</style>
</head>
<body>
<div class="container">
  <div class="logo">
    <h1>%s</h1>
    <span class="badge">%s</span>
  </div>
  <div class="card">
    <h2>Sign In</h2>
    <p>Enter your corporate credentials to continue.</p>
    %s
    <form method="POST" action="/login">
      <div class="field">
        <label>Username</label>
        <input type="text" name="username" placeholder="firstname.lastname" autocomplete="username" required>
      </div>
      <div class="field">
        <label>Password</label>
        <input type="password" name="password" placeholder="••••••••" autocomplete="current-password" required>
      </div>
      <button type="submit" class="btn">Sign In</button>
    </form>
  </div>
  <div class="footer">Powered by InternalOps v3.2.1 • IT Helpdesk: ext. 4400</div>
</div>
</body>
</html>`, safeName, bgColor, cardColor, cardColor, bgColor, accentColor, accentColor, safeName, badgeText, errHTML)
}
