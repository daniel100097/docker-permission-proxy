package authz

import (
	"net/http/httptest"
	"testing"

	"github.com/danielvolz/docker-permission-proxy/internal/classifier"
	"github.com/danielvolz/docker-permission-proxy/internal/config"
)

// TestEngine_ExecUnmatchedRuleFallsBackToDefaultAsk reproduces the deployment
// case where a narrow exec allow-rule (selected by container label) is
// registered alongside DPP_DEFAULT=ask. A container that does NOT match the
// rule's selectors must fall back to the default ask flow instead of being
// hard-denied with "no rule matched".
func TestEngine_ExecUnmatchedRuleFallsBackToDefaultAsk(t *testing.T) {
	rules := []*config.Rule{{
		Name:          "devexec",
		Decision:      config.DecisionAllow,
		Actions:       map[string]bool{"exec": true},
		Targets:       map[string]bool{"container": true},
		MatchLabels:   map[string]string{"team": "devbox"},
		ExecUserAllow: map[string]bool{"1000": true},
	}}

	containers := map[string]map[string]interface{}{
		// No team=devbox label → devexec selector does not match.
		"agent": {
			"Id":   "agentfull",
			"Name": "/devbox-agent",
			"Config": map[string]interface{}{
				"Image":  "devbox-agent",
				"Labels": map[string]interface{}{},
			},
		},
		// team=devbox label → devexec selector matches.
		"dev": {
			"Id":   "devfull",
			"Name": "/devbox",
			"Config": map[string]interface{}{
				"Image":  "devbox",
				"Labels": map[string]interface{}{"team": "devbox"},
			},
		},
	}
	server := mockDockerServer(containers)
	defer server.Close()

	cfg := &config.Config{Rules: rules, Default: "ask", Upstream: server.URL}
	e := newTestEngineWithHTTP(cfg, server.URL)

	authorize := func(id, user string) Decision {
		body := []byte(`{"Cmd":["bash"]}`)
		if user != "" {
			body = []byte(`{"User":"` + user + `","Cmd":["bash"]}`)
		}
		class := classifier.Classification{Action: "exec", Target: "container", ID: id}
		req := httptest.NewRequest("POST", "/containers/"+id+"/exec", nil)
		return e.Authorize(req, class, body)
	}

	// Unmatched container, non-root user → ask (NOT a hard deny).
	if d := authorize("agent", "1000"); !d.NeedsConfirmation || d.Allowed {
		t.Errorf("expected ask for unmatched exec with user 1000, got: %+v", d)
	}

	// Unmatched container, root user → still denied (never prompt for root).
	if d := authorize("agent", "0"); d.Allowed || d.NeedsConfirmation {
		t.Errorf("expected hard deny for unmatched exec as root, got: %+v", d)
	}

	// Matched container, allowlisted user → allowed outright (no prompt).
	if d := authorize("dev", "1000"); !d.Allowed {
		t.Errorf("expected allow for matched exec with allowlisted user, got: %+v", d)
	}
}
