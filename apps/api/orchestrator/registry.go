package orchestrator

import (
	"fmt"

	"github.com/phantommesh/api/honeypots"
	"github.com/phantommesh/api/honeypots/cowrie"
	"github.com/phantommesh/api/honeypots/custom"
	"github.com/phantommesh/api/honeypots/opencanary"
	"github.com/phantommesh/api/models"
)

// Registry maps HoneypotType identifiers to their concrete adapter implementations.
// Adapters are registered at startup and consulted during every deployment.
type Registry struct {
	adapters map[models.HoneypotType]honeypots.Adapter
}

// NewRegistry constructs the default adapter registry with all built-in adapters.
func NewRegistry() *Registry {
	r := &Registry{
		adapters: make(map[models.HoneypotType]honeypots.Adapter),
	}

	// Register all built-in honeypot technology adapters.
	r.Register(cowrie.New())
	r.Register(opencanary.New())
	r.Register(custom.NewFakeAdmin())
	r.Register(custom.NewFakeAPI())

	return r
}

// Register adds an adapter to the registry. Safe to call after startup for plugins.
func (r *Registry) Register(adapter honeypots.Adapter) {
	r.adapters[adapter.Type()] = adapter
}

// Get retrieves an adapter by HoneypotType.
func (r *Registry) Get(t models.HoneypotType) (honeypots.Adapter, error) {
	adapter, ok := r.adapters[t]
	if !ok {
		return nil, fmt.Errorf("no adapter registered for type %q", t)
	}
	return adapter, nil
}

// All returns all registered adapters.
func (r *Registry) All() []honeypots.Adapter {
	all := make([]honeypots.Adapter, 0, len(r.adapters))
	for _, a := range r.adapters {
		all = append(all, a)
	}
	return all
}

// Templates returns the list of available deception templates from registered adapters.
func (r *Registry) Templates() []models.DeceptionTemplate {
	templates := []models.DeceptionTemplate{
		{
			ID:          "cowrie-ssh",
			Name:        "Cowrie SSH Honeypot",
			Description: "Medium-interaction SSH honeypot that emulates an Ubuntu server. Captures credentials, commands, and file download attempts.",
			Type:        models.HoneypotTypeCowrie,
			Protocol:    models.ProtocolSSH,
			ImageName:   "phantommeshcyberdeceptionplatform-cowrie:latest",
			DefaultPort: 2222,
			Tags:        []string{"ssh", "credential-capture", "command-logging"},
			Config: map[string]interface{}{
				"hostname": "ubuntu-server-01",
				"motd":     "Welcome to Ubuntu 22.04.3 LTS",
			},
		},
		{
			ID:          "opencanary-http",
			Name:        "OpenCanary HTTP Service",
			Description: "Multi-protocol canary that simulates web services, FTP, SSH, and detects port scanning activity.",
			Type:        models.HoneypotTypeOpenCanary,
			Protocol:    models.ProtocolHTTP,
			ImageName:   "phantommeshcyberdeceptionplatform-opencanary:latest",
			DefaultPort: 8080,
			Tags:        []string{"http", "ftp", "multi-protocol", "port-scan-detection"},
			Config:      map[string]interface{}{},
		},
		{
			ID:          "fake-admin-panel",
			Name:        "Fake Admin Panel",
			Description: "Deceptive internal admin dashboard that captures credential attempts and records attacker behavior against administrative interfaces.",
			Type:        models.HoneypotTypeFakeAdmin,
			Protocol:    models.ProtocolHTTP,
			ImageName:   "phantommeshcyberdeceptionplatform-fake-admin:latest",
			DefaultPort: 9090,
			Tags:        []string{"http", "admin", "credential-capture", "web"},
			Config: map[string]interface{}{
				"app_name": "InternalOps Dashboard",
			},
		},
		{
			ID:          "devops-stack",
			Name:        "DevOps Infrastructure Profile",
			Description: "Coordinated deployment of Jenkins, Grafana, and Internal Dashboard simulations. Ideal for trapping attackers focused on supply-chain and internal tool enumeration.",
			Type:        models.HoneypotTypeFakeAdmin,
			Protocol:    models.ProtocolHTTP,
			ImageName:   "phantommeshcyberdeceptionplatform-fake-admin:latest",
			DefaultPort: 9090,
			Tags:        []string{"devops", "jenkins", "grafana", "meta-template"},
			Config: map[string]interface{}{
				"profile":      "devops",
				"app_name":     "DevOps Central (Internal)",
				"SERVICE_TYPE": "devops",
			},
		},
		{
			ID:          "enterprise-saas",
			Name:        "Enterprise SaaS Profile",
			Description: "Simulates a cloud-native SaaS environment with multiple deceptive API gateways and authentication portals.",
			Type:        models.HoneypotTypeCustomAPI,
			Protocol:    models.ProtocolHTTP,
			ImageName:   "phantommeshcyberdeceptionplatform-fake-admin:latest",
			DefaultPort: 8080,
			Tags:        []string{"cloud", "saas", "api", "meta-template"},
			Config: map[string]interface{}{
				"profile":      "saas",
				"app_name":     "Enterprise SaaS Portal",
				"SERVICE_TYPE": "custom_api",
			},
		},
	}
	return templates
}
