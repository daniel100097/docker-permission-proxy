package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielvolz/docker-permission-proxy/internal/config"
	"github.com/danielvolz/docker-permission-proxy/internal/confirm"
)

// countingConfirmer records how many times the desktop dialog would be invoked.
type countingConfirmer struct {
	allow bool
	calls int
}

func (c *countingConfirmer) Ask(_ context.Context, _ confirm.Request) (bool, error) {
	c.calls++
	return c.allow, nil
}

// flipApprovalsTrue rewrites every approve_always:false in the file to true,
// simulating an operator hand-editing the queue, and bumps mtime to be safe.
func flipApprovalsTrue(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read approvals file: %v", err)
	}
	flipped := strings.ReplaceAll(string(data), "approve_always: false", "approve_always: true")
	if flipped == string(data) {
		t.Fatalf("nothing to flip in approvals file:\n%s", data)
	}
	if err := os.WriteFile(path, []byte(flipped), 0o644); err != nil {
		t.Fatalf("write approvals file: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(path, future, future)
}

func newApprovalsHandler(t *testing.T, docker *httptest.Server, def string, rules []*config.Rule) (*Handler, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "approvals.yaml")
	cfg := &config.Config{
		Upstream:       docker.URL,
		Default:        def,
		ConfirmTimeout: 2 * time.Second,
		ApprovalsFile:  path,
		Rules:          rules,
	}
	return NewHandler(cfg), path
}

func doRequest(t *testing.T, handler http.Handler, method, target string, body io.Reader) *http.Response {
	t.Helper()
	proxy := httptest.NewServer(handler)
	t.Cleanup(proxy.Close)
	req, _ := http.NewRequest(method, proxy.URL+target, body)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, target, err)
	}
	return resp
}

func TestApprovals_RecordsThenAllowsAfterFlip(t *testing.T) {
	docker := mockDocker(t)
	defer docker.Close()
	handler, path := newApprovalsHandler(t, docker, "deny", nil)

	// First request: default-deny, not yet approved → denied, but recorded.
	resp := doRequest(t, handler, "POST", "/containers/dev-app/restart", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 before approval, got %d", resp.StatusCode)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("approvals file should have been created: %v", err)
	}
	if !strings.Contains(string(data), "action: restart") || !strings.Contains(string(data), "image: myapp:latest") {
		t.Fatalf("request was not recorded with its image scope:\n%s", data)
	}
	if !strings.Contains(string(data), "approve_always: false") {
		t.Fatalf("recorded entry should default to false:\n%s", data)
	}

	// Operator flips it to true; the next identical request is allowed live.
	flipApprovalsTrue(t, path)
	resp = doRequest(t, handler, "POST", "/containers/dev-app/restart", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 after flipping approve_always, got %d", resp.StatusCode)
	}
}

func TestApprovals_AskSkipsDialogWhenApproved(t *testing.T) {
	docker := mockDocker(t)
	defer docker.Close()
	handler, path := newApprovalsHandler(t, docker, "ask", nil)

	// Pre-seed the queue by issuing one request the dialog denies.
	deny := &countingConfirmer{allow: false}
	handler.confirmer = deny
	resp := doRequest(t, handler, "POST", "/containers/dev-app/restart", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when dialog denies, got %d", resp.StatusCode)
	}
	if deny.calls != 1 {
		t.Fatalf("expected the dialog to be consulted once, got %d", deny.calls)
	}

	// Flip to approve_always; the dialog must now be bypassed entirely.
	flipApprovalsTrue(t, path)
	count := &countingConfirmer{allow: false}
	handler.confirmer = count
	resp = doRequest(t, handler, "POST", "/containers/dev-app/restart", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 after approval, got %d", resp.StatusCode)
	}
	if count.calls != 0 {
		t.Fatalf("an approved request must not invoke the dialog, got %d calls", count.calls)
	}
}

func TestApprovals_CannotOverrideExplicitDeny(t *testing.T) {
	docker := mockDocker(t)
	defer docker.Close()
	rules := []*config.Rule{{
		Name: "blockrestart", Decision: config.DecisionDeny, MatchAny: true,
		Actions: map[string]bool{"restart": true}, Targets: map[string]bool{"container": true},
	}}
	handler, path := newApprovalsHandler(t, docker, "deny", rules)

	resp := doRequest(t, handler, "POST", "/containers/dev-app/restart", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 from deny rule, got %d", resp.StatusCode)
	}

	// Even flipped to true, an explicit deny rule must win.
	flipApprovalsTrue(t, path)
	resp = doRequest(t, handler, "POST", "/containers/dev-app/restart", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve_always must NOT override an explicit deny rule, got %d", resp.StatusCode)
	}
}

func TestApprovals_NonRootExecRoundTrip(t *testing.T) {
	docker := mockDocker(t)
	defer docker.Close()
	handler, path := newApprovalsHandler(t, docker, "deny", nil)

	execBody := func() io.Reader { return strings.NewReader(`{"User":"1000","Cmd":["bash"]}`) }

	// Create denied by default; recorded for approval.
	resp := doRequest(t, handler, "POST", "/containers/dev-app/exec", execBody())
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unapproved exec create, got %d", resp.StatusCode)
	}

	flipApprovalsTrue(t, path)

	// Create now allowed → forwards and yields an exec-id that is marked approved.
	resp = doRequest(t, handler, "POST", "/containers/dev-app/exec", execBody())
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected exec create to succeed after approval, got %d: %s", resp.StatusCode, body)
	}

	// The follow-up start (empty body, by exec-id) must be allowed via the cache.
	resp = doRequest(t, handler, "POST", "/exec/exec-id-123/start", strings.NewReader(`{}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected approved exec start to succeed, got %d", resp.StatusCode)
	}

	// Sanity: a root exec must stay denied even though the file is all-true.
	resp = doRequest(t, handler, "POST", "/containers/dev-app/exec", strings.NewReader(`{"User":"0","Cmd":["bash"]}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("root exec must never be approvable via the file, got %d", resp.StatusCode)
	}
}
