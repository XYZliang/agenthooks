package agenthooks_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/speakeasy-api/agenthooks"
	"github.com/speakeasy-api/agenthooks/agenthookstest"
	"github.com/speakeasy-api/agenthooks/install"
)

func quietCodeBuddyRunner(opts ...agenthooks.Option) *agenthooks.Runner {
	base := []agenthooks.Option{
		agenthooks.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
		agenthooks.WithoutDedup(),
		agenthooks.WithoutBackfill(),
	}
	return agenthooks.New(append(base, opts...)...)
}

func codebuddyFixture(t *testing.T, name string) []byte {
	t.Helper()
	return agenthookstest.Fixture(t, "codebuddy/"+name)
}

func decodeStdout(t *testing.T, res agenthookstest.Result) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		t.Fatalf("stdout %q: %v", res.Stdout, err)
	}
	return out
}

// TestCodeBuddyPermissionDecisions pins the PermissionRequest answer shape:
// CodeBuddy reads hookSpecificOutput.decision.behavior and shows
// decision.message on deny (quirk #55). A permissionDecision answer is ignored.
func TestCodeBuddyPermissionDecisions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		decide agenthooks.ToolPreDecision
		want   string
	}{
		{"allow", agenthooks.Allow(), `{"hookSpecificOutput":{"decision":{"behavior":"allow"},"hookEventName":"PermissionRequest"}}`},
		{"deny", agenthooks.Deny("blocked by policy"), `{"hookSpecificOutput":{"decision":{"behavior":"deny","message":"blocked by policy"},"hookEventName":"PermissionRequest"}}`},
		{"no decision", agenthooks.NoDecision(), `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := quietCodeBuddyRunner()
			var seen *agenthooks.PermissionEvent
			r.OnPermission(func(ctx context.Context, e *agenthooks.PermissionEvent) (agenthooks.ToolPreDecision, error) {
				seen = e
				return tc.decide, nil
			})
			res := agenthookstest.Invoke(t, r, agenthooks.ProviderCodeBuddy, codebuddyFixture(t, "permission_request.json"))
			if got := strings.TrimSpace(string(res.Stdout)); got != tc.want || res.ExitCode != 0 {
				t.Fatalf("stdout = %s (exit %d), want %s", got, res.ExitCode, tc.want)
			}
			if seen == nil || seen.Tool.Name != "Bash" || seen.Tool.Canonical != agenthooks.ToolShell || seen.Tool.ID != "call_adapter_probe" {
				t.Fatalf("permission event = %+v", seen)
			}
			if seen.Session.TurnID == "" || seen.Variant != agenthooks.VariantCLI {
				t.Fatalf("turn id %q / variant %q not decoded", seen.Session.TurnID, seen.Variant)
			}
		})
	}
}

// TestCodeBuddyPermissionAskDegrades: PermissionRequest has no ask, so the
// policy must degrade it before encode.
func TestCodeBuddyPermissionAskDegrades(t *testing.T) {
	r := quietCodeBuddyRunner(agenthooks.WithPolicy(agenthooks.Policy{AskFallback: agenthooks.FallbackNoDecision}))
	r.OnPermission(func(ctx context.Context, e *agenthooks.PermissionEvent) (agenthooks.ToolPreDecision, error) {
		return agenthooks.AskUser("confirm?"), nil
	})
	res := agenthookstest.Invoke(t, r, agenthooks.ProviderCodeBuddy, codebuddyFixture(t, "permission_request.json"))
	agenthookstest.AssertNoOp(t, agenthooks.ProviderCodeBuddy, res)
}

// TestCodeBuddyIDEVariant: the IDE's embedded harness stamps client
// CodeBuddyIDE; a Remote SSH host's hook process carries SSH_CONNECTION.
func TestCodeBuddyIDEVariant(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want agenthooks.Variant
	}{
		{"local IDE", nil, agenthooks.VariantIDE},
		{"remote ssh IDE", map[string]string{"SSH_CONNECTION": "10.0.0.2 51000 10.0.0.9 22"}, agenthooks.VariantRemote},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_CONNECTION", "")
			t.Setenv("SSH_CLIENT", "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			r := quietCodeBuddyRunner()
			var got agenthooks.Variant
			r.OnPermission(func(ctx context.Context, e *agenthooks.PermissionEvent) (agenthooks.ToolPreDecision, error) {
				got = e.Variant
				return agenthooks.NoDecision(), nil
			})
			agenthookstest.Invoke(t, r, agenthooks.ProviderCodeBuddy, codebuddyFixture(t, "permission_request_ide.json"))
			if got != tc.want {
				t.Fatalf("variant = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCodeBuddyStopContinue: Stop keeps the agent working only on
// decision:"block"; continue:false ends the turn (quirk #56).
func TestCodeBuddyStopContinue(t *testing.T) {
	r := quietCodeBuddyRunner()
	r.OnStop(func(ctx context.Context, e *agenthooks.StopEvent) (agenthooks.StopDecision, error) {
		if e.FinalMessage != "Probe finished." {
			t.Errorf("final message = %q", e.FinalMessage)
		}
		return agenthooks.ContinueWith("run the tests"), nil
	})
	out := decodeStdout(t, agenthookstest.Invoke(t, r, agenthooks.ProviderCodeBuddy, codebuddyFixture(t, "stop.json")))
	if out["decision"] != "block" || out["reason"] != "run the tests" || out["continue"] != nil {
		t.Fatalf("stop output = %v", out)
	}
}

// TestCodeBuddyPromptBlock: UserPromptSubmit blocks on continue:false.
func TestCodeBuddyPromptBlock(t *testing.T) {
	r := quietCodeBuddyRunner()
	r.OnPromptSubmitted(func(ctx context.Context, e *agenthooks.PromptEvent) (agenthooks.PromptDecision, error) {
		return agenthooks.BlockPrompt("contains a secret"), nil
	})
	out := decodeStdout(t, agenthookstest.Invoke(t, r, agenthooks.ProviderCodeBuddy, codebuddyFixture(t, "user_prompt_submit.json")))
	if out["continue"] != false || out["reason"] != "contains a secret" || out["decision"] != nil {
		t.Fatalf("prompt output = %v", out)
	}
}

// TestCodeBuddyPreToolUseClaudeSchema: PreToolUse keeps Claude's output.
func TestCodeBuddyPreToolUseClaudeSchema(t *testing.T) {
	r := quietCodeBuddyRunner()
	r.OnToolPre(func(ctx context.Context, e *agenthooks.ToolPreEvent) (agenthooks.ToolPreDecision, error) {
		return agenthooks.Deny("no shell"), nil
	})
	res := agenthookstest.Invoke(t, r, agenthooks.ProviderCodeBuddy, codebuddyFixture(t, "pre_tool_use.json"))
	want := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no shell"}}`
	if got := strings.TrimSpace(string(res.Stdout)); got != want {
		t.Fatalf("stdout = %s, want %s", got, want)
	}
}

// TestCodeBuddyEnvDetection: CodeBuddy's hook env (CODEBUDDY_PROJECT_DIR
// beside the cross-set CLAUDE_PROJECT_DIR) must not read as Claude Code.
func TestCodeBuddyEnvDetection(t *testing.T) {
	t.Setenv("CLAUDE_PROJECT_DIR", "/work/repo")
	t.Setenv("CODEBUDDY_PROJECT_DIR", "/work/repo")
	r := quietCodeBuddyRunner()
	var got agenthooks.Provider
	r.OnAny(func(ctx context.Context, e *agenthooks.Event) error { got = e.Provider; return nil })
	var stdout, stderr strings.Builder
	r.Run(context.Background(), []string{"agenthooks", "run"}, strings.NewReader(string(codebuddyFixture(t, "session_start.json"))), &stdout, &stderr)
	if got != agenthooks.ProviderCodeBuddy {
		t.Fatalf("provider = %q, want codebuddy", got)
	}
}

// TestCodeBuddyShapeDetection: with no env and no flag, the payload's
// client/version pair identifies CodeBuddy.
func TestCodeBuddyShapeDetection(t *testing.T) {
	for _, k := range []string{"CODEBUDDY_PROJECT_DIR", "CODEBUDDY_SESSION_ID", "CLAUDE_PROJECT_DIR", "CLAUDECODE", "CLAUDE_PLUGIN_ROOT"} {
		t.Setenv(k, "")
	}
	r := quietCodeBuddyRunner()
	var got agenthooks.Provider
	r.OnAny(func(ctx context.Context, e *agenthooks.Event) error { got = e.Provider; return nil })
	var stdout, stderr strings.Builder
	r.Run(context.Background(), []string{"agenthooks", "run"}, strings.NewReader(string(codebuddyFixture(t, "pre_tool_use.json"))), &stdout, &stderr)
	if got != agenthooks.ProviderCodeBuddy {
		t.Fatalf("provider = %q, want codebuddy", got)
	}
}

// TestCodeBuddyInstall renders user-scope settings and merges them into an
// existing file without touching foreign hooks.
func TestCodeBuddyInstall(t *testing.T) {
	dir := t.TempDir()
	existing := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/local/bin/other-tool"}]}]},"permissions":{"defaultMode":"default"}}`
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	m := install.Manifest{
		Command: []string{"/opt/bridge"},
		Hooks: []install.HookSpec{
			{Kind: agenthooks.KindPermission, Blocking: true, Timeout: 600e9},
			{Kind: agenthooks.KindStop},
			{Kind: agenthooks.KindToolPre, Tools: agenthooks.ToolMatcher{Canonical: []agenthooks.CanonicalTool{agenthooks.ToolShell}}},
		},
	}
	if err := install.Install(context.Background(), m, install.Target{Provider: agenthooks.ProviderCodeBuddy, Scope: install.ScopeUser, Dir: dir}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`/opt/bridge agenthooks run --provider=codebuddy --timeout=10m0s`,
		`"matcher": "Bash|PowerShell"`,
		`"timeout": 600`,
		`/usr/local/bin/other-tool`,
		`"defaultMode": "default"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("settings.json missing %s:\n%s", want, s)
		}
	}
	if _, err := install.Render(m, install.Target{Provider: agenthooks.ProviderCodeBuddy, Scope: install.ScopePlugin}); err == nil {
		t.Error("plugin scope should be rejected")
	}
}
