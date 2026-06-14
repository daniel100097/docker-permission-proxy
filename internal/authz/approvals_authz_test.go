package authz

import (
	"net/http/httptest"
	"testing"

	"github.com/danielvolz/docker-permission-proxy/internal/classifier"
	"github.com/danielvolz/docker-permission-proxy/internal/config"
)

// containerWeb returns a mock-docker container set with one image-bearing container.
func containerWeb() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"web": {
			"Id":   "webfull",
			"Name": "/web",
			"Config": map[string]interface{}{
				"Image":  "nginx:latest",
				"Labels": map[string]interface{}{},
			},
		},
	}
}

func TestDecision_NeverOverride(t *testing.T) {
	server := mockDockerServer(containerWeb())
	defer server.Close()

	tests := []struct {
		name          string
		cfg           *config.Config
		class         classifier.Classification
		body          string
		wantOverride  bool // expected !NeverOverride (i.e. the file MAY upgrade it)
		wantAllowed   bool
		wantNeedsConf bool
	}{
		{
			name:         "unknown action is never overridable",
			cfg:          &config.Config{Default: "deny", Upstream: server.URL},
			class:        classifier.Classification{Action: "unknown", Target: "unknown"},
			wantOverride: false,
		},
		{
			name: "explicit deny rule is never overridable",
			cfg: &config.Config{Default: "deny", Upstream: server.URL, Rules: []*config.Rule{{
				Name: "block", Decision: config.DecisionDeny, MatchAny: true,
				Actions: map[string]bool{"restart": true}, Targets: map[string]bool{"container": true},
			}}},
			class:        classifier.Classification{Action: "restart", Target: "container", ID: "web"},
			wantOverride: false,
		},
		{
			name:         "default-deny non-exec is overridable",
			cfg:          &config.Config{Default: "deny", Upstream: server.URL},
			class:        classifier.Classification{Action: "restart", Target: "container", ID: "web"},
			wantOverride: true,
		},
		{
			name:          "default-ask is overridable",
			cfg:           &config.Config{Default: "ask", Upstream: server.URL},
			class:         classifier.Classification{Action: "restart", Target: "container", ID: "web"},
			wantOverride:  true,
			wantNeedsConf: true,
		},
		{
			name:         "default-ask root exec is never overridable",
			cfg:          &config.Config{Default: "ask", Upstream: server.URL},
			class:        classifier.Classification{Action: "exec", Target: "container", ID: "web"},
			body:         `{"User":"0","Cmd":["bash"]}`,
			wantOverride: false,
		},
		{
			name:         "default-deny root exec create is never overridable",
			cfg:          &config.Config{Default: "deny", Upstream: server.URL},
			class:        classifier.Classification{Action: "exec", Target: "container", ID: "web"},
			body:         `{"User":"root","Cmd":["bash"]}`,
			wantOverride: false,
		},
		{
			name:         "default-deny non-root exec create is overridable",
			cfg:          &config.Config{Default: "deny", Upstream: server.URL},
			class:        classifier.Classification{Action: "exec", Target: "container", ID: "web"},
			body:         `{"User":"1000","Cmd":["bash"]}`,
			wantOverride: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEngineWithHTTP(tc.cfg, server.URL)
			req := httptest.NewRequest("POST", "/x", nil)
			d := e.Authorize(req, tc.class, []byte(tc.body))

			if got := !d.NeverOverride; got != tc.wantOverride {
				t.Fatalf("override = %v, want %v (decision: %+v)", got, tc.wantOverride, d)
			}
			if d.Allowed {
				t.Fatalf("these cases should not be allowed outright: %+v", d)
			}
		})
	}
}

func TestApprovedExecFollowupAllowed(t *testing.T) {
	server := mockDockerServer(containerWeb())
	defer server.Close()
	cfg := &config.Config{Default: "deny", Upstream: server.URL}
	e := newTestEngineWithHTTP(cfg, server.URL)

	const execID = "exec-abc"
	e.StoreExecID(execID, "web")

	start := func() Decision {
		req := httptest.NewRequest("POST", "/exec/"+execID+"/start", nil)
		class := classifier.Classification{Action: "exec.start", Target: "container", ID: execID}
		return e.Authorize(req, class, []byte(`{}`))
	}

	// Without marking, a default-deny exec follow-up is denied.
	if d := start(); d.Allowed {
		t.Fatalf("unmarked exec follow-up should be denied, got: %+v", d)
	}

	// After the create is marked approved, the follow-up is allowed by exec-id.
	e.MarkExecApproved(execID)
	if d := start(); !d.Allowed {
		t.Fatalf("approved exec follow-up should be allowed, got: %+v", d)
	}

	// An unmapped exec-id is a hard, non-overridable deny.
	req := httptest.NewRequest("POST", "/exec/nope/start", nil)
	class := classifier.Classification{Action: "exec.start", Target: "container", ID: "nope"}
	if d := e.Authorize(req, class, []byte(`{}`)); d.Allowed || !d.NeverOverride {
		t.Fatalf("unknown exec id must be a non-overridable deny, got: %+v", d)
	}
}
