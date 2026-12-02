package install

import (
	"errors"
	"io/fs"

	"github.com/speakeasy-api/agenthooks"
)

// kindToCodeBuddy maps unified kinds to CodeBuddy hook event names. They are
// Claude Code's names; CodeBuddy has no MessageDisplay equivalent.
var kindToCodeBuddy = map[agenthooks.EventKind]string{
	agenthooks.KindSessionStart:    "SessionStart",
	agenthooks.KindSessionEnd:      "SessionEnd",
	agenthooks.KindPromptSubmitted: "UserPromptSubmit",
	agenthooks.KindToolPre:         "PreToolUse",
	agenthooks.KindToolPost:        "PostToolUse",
	agenthooks.KindToolError:       "PostToolUseFailure",
	agenthooks.KindPermission:      "PermissionRequest",
	agenthooks.KindStop:            "Stop",
	agenthooks.KindSubagentStart:   "SubagentStart",
	agenthooks.KindSubagentStop:    "SubagentStop",
	agenthooks.KindCompactPre:      "PreCompact",
	agenthooks.KindCompactPost:     "PostCompact",
	agenthooks.KindNotification:    "Notification",
	agenthooks.KindFileEdited:      "FileChanged",
}

// renderCodeBuddy emits CodeBuddy settings. The CLI and the IDE's embedded
// agent-harness read the same files: ~/.codebuddy/settings.json (user) and
// <project>/.codebuddy/settings.json (project); on a Remote SSH workspace
// those are the remote host's files. The timeout is written on the command
// (seconds); CodeBuddy has no async switch, so non-blocking specs simply
// answer fast.
func renderCodeBuddy(m Manifest, t Target) (fs.FS, error) {
	if t.Scope == ScopePlugin {
		return nil, errors.New("install: codebuddy plugin scope is not supported; use ScopeUser or ScopeProject")
	}
	hooks := map[string][]claudeMatcherEntry{}
	for _, spec := range m.Hooks {
		event, ok := kindToCodeBuddy[spec.Kind]
		if !ok {
			continue
		}
		matcher, _ := agenthooks.CompileMatcher(agenthooks.ProviderCodeBuddy, spec.Tools)
		hooks[event] = append(hooks[event], claudeMatcherEntry{
			Matcher: matcher,
			Hooks: []claudeHookCmd{{
				Type:    "command",
				Command: hookCommand(m, agenthooks.ProviderCodeBuddy, spec),
				Timeout: timeoutSeconds(spec),
			}},
		})
	}
	hooksJSON, err := jsonFile(map[string]any{"hooks": hooks})
	if err != nil {
		return nil, err
	}
	if t.Scope == ScopeProject {
		return memFS(map[string][]byte{".codebuddy/settings.json": hooksJSON}), nil
	}
	// ScopeUser: Target.Dir is ~/.codebuddy (or $CODEBUDDY_CONFIG_DIR).
	return memFS(map[string][]byte{"settings.json": hooksJSON}), nil
}
