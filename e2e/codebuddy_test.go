package e2e

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/speakeasy-api/agenthooks"
	"github.com/speakeasy-api/agenthooks/install"
)

// CodeBuddy hooks live in $CODEBUDDY_CONFIG_DIR/settings.json (default
// ~/.codebuddy). Each test points CODEBUDDY_CONFIG_DIR at a sandbox seeded
// with nothing but the installed hooks; the CLI keeps using the user's real
// login, so these runs spend real tokens like every other e2e suite.

func runCodeBuddy(t *testing.T, proj, configDir, prompt string, extra ...string) string {
	t.Helper()
	bin := requireE2E(t, "codebuddy")
	args := append([]string{"-p", prompt, "--permission-mode", "default", "--allowedTools", "Bash"}, extra...)
	out, err := runAgent(t, proj, []string{"CODEBUDDY_CONFIG_DIR=" + configDir}, bin, args...)
	if err != nil {
		t.Logf("codebuddy -p exited with %v (runToolTurn retries if no events landed)", err)
	}
	return out
}

// TestCodeBuddyEvents installs user-scope hooks into a sandbox config dir and
// verifies the standard event sequence decodes from a real CodeBuddy Code
// run, as provider codebuddy (not Claude, whose env it cross-sets).
func TestCodeBuddyEvents(t *testing.T) {
	t.Parallel()
	requireE2E(t, "codebuddy")
	rec, proj := runToolTurn(t, func() (recorder, string) {
		rec := newRecorder(t, "")
		proj, cfg := t.TempDir(), t.TempDir()
		installHooks(t, rec, agenthooks.ProviderCodeBuddy, install.ScopeUser, cfg)
		runCodeBuddy(t, proj, cfg, shellMarkerPrompt("codebuddy-marker.txt"))
		return rec, proj
	})
	evs := rec.events(t)
	requireKinds(t, evs,
		agenthooks.KindSessionStart,
		agenthooks.KindPromptSubmitted,
		agenthooks.KindToolPre,
		agenthooks.KindToolPost,
		agenthooks.KindStop,
	)
	requireNoBackfill(t, evs)
	for _, e := range evs {
		if e.Provider != string(agenthooks.ProviderCodeBuddy) {
			t.Errorf("event decoded as %q, want codebuddy: %s", e.Provider, e.Native)
		}
	}
	if !markerExists(proj, "codebuddy-marker.txt") {
		t.Error("marker missing: allowed shell command did not run")
	}
}

// TestCodeBuddyDeny verifies a PreToolUse Deny blocks the tool in a real run.
func TestCodeBuddyDeny(t *testing.T) {
	t.Parallel()
	requireE2E(t, "codebuddy")
	rec, proj := runToolTurn(t, func() (recorder, string) {
		rec := newRecorder(t, string(agenthooks.ToolShell))
		proj, cfg := t.TempDir(), t.TempDir()
		installHooks(t, rec, agenthooks.ProviderCodeBuddy, install.ScopeUser, cfg)
		runCodeBuddy(t, proj, cfg, shellMarkerPrompt("codebuddy-denied.txt"))
		return rec, proj
	})
	if markerExists(proj, "codebuddy-denied.txt") {
		t.Error("marker exists: denied shell command ran anyway")
	}
	denied := false
	for _, e := range typedToolPres(rec.events(t)) {
		denied = denied || e.Denied
	}
	if !denied {
		t.Errorf("no tool.pre recorded a deny; got:\n%s", summarize(rec.events(t)))
	}
}

// TestCodeBuddyStopContinue verifies ContinueWith keeps a real run going.
func TestCodeBuddyStopContinue(t *testing.T) {
	t.Parallel()
	requireE2E(t, "codebuddy")
	rec := newRecorderWithConfig(t, recorderConfig{ContinueInstruction: "Reply with the single word AGENTHOOKS_CONTINUED and stop."})
	proj, cfg := t.TempDir(), t.TempDir()
	installHooks(t, rec, agenthooks.ProviderCodeBuddy, install.ScopeUser, cfg)
	out := runCodeBuddy(t, proj, cfg, "Reply with the single word READY and nothing else.")
	stops := ofKind(rec.events(t), agenthooks.KindStop)
	if len(stops) < 2 && !strings.Contains(out, "AGENTHOOKS_CONTINUED") {
		t.Errorf("agent did not continue after ContinueWith; stops=%d\noutput:\n%s", len(stops), tail(out, 2000))
	}
}

// TestCodeBuddyPermissionRequest answers the native permission prompt from
// the hook in a real run: allow runs the command without any UI, deny blocks
// it and surfaces the hook's message to the agent (quirk #55).
func TestCodeBuddyPermissionRequest(t *testing.T) {
	t.Parallel()
	requireE2E(t, "codebuddy")
	for _, decision := range []string{"allow", "deny"} {
		t.Run(decision, func(t *testing.T) {
			marker := "codebuddy-permission-" + decision + ".txt"
			rec := newRecorderWithConfig(t, recorderConfig{Permission: decision})
			proj, cfg := t.TempDir(), t.TempDir()
			installHooks(t, rec, agenthooks.ProviderCodeBuddy, install.ScopeUser, cfg)
			m := manifest(rec.Bin)
			m.Hooks = append(m.Hooks, install.HookSpec{Kind: agenthooks.KindPermission, Blocking: true, Timeout: 30 * time.Second})
			if err := install.Install(context.Background(), m, install.Target{Provider: agenthooks.ProviderCodeBuddy, Scope: install.ScopeUser, Dir: cfg}); err != nil {
				t.Fatal(err)
			}
			// Print mode only consults PermissionRequest when an ask rule
			// matches; without one it denies headlessly before any hook runs.
			askBash(t, cfg)
			// No --allowedTools: Bash must go through the permission prompt.
			bin := requireE2E(t, "codebuddy")
			out, _ := runAgent(t, proj, []string{"CODEBUDDY_CONFIG_DIR=" + cfg}, bin, "-p", shellMarkerPrompt(marker), "--permission-mode", "default")
			asked := false
			for _, e := range rec.events(t) {
				asked = asked || (e.Typed && e.Kind == string(agenthooks.KindPermission))
			}
			if !asked {
				t.Skipf("model made no permission-gated call; output:\n%s", tail(out, 1500))
			}
			if got := markerExists(proj, marker); got != (decision == "allow") {
				t.Errorf("%s: marker exists = %v\noutput:\n%s", decision, got, tail(out, 2000))
			}
		})
	}
}

// askBash adds permissions.ask ["Bash"] to the sandbox settings, keeping the
// installed hooks.
func askBash(t *testing.T, cfg string) {
	t.Helper()
	path := filepath.Join(cfg, "settings.json")
	var settings map[string]any
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	settings["permissions"] = map[string]any{"ask": []string{"Bash"}}
	out, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}
