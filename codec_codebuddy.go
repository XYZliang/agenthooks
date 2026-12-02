package agenthooks

import (
	"encoding/json"
	"time"
)

// CodeBuddy dialect (CodeBuddy Code CLI and the agent-harness embedded in
// CodeBuddy IDE 5.x, locally or on a Remote SSH host): Claude-shaped
// snake_case JSON on stdin with additions. Every payload names its runtime in
// "client" ("CLI", "CodeBuddyIDE", ...) and "version"; tool events carry both
// call_id and tool_use_id; turn events carry generation_id. PermissionRequest
// answers on hookSpecificOutput.decision {behavior, message} instead of
// permissionDecision (quirk #55). Stop/SubagentStop continue only on
// decision:"block" (or exit 2) even though the docs call that deprecated:
// continue:false ends the turn instead (quirk #56). UserPromptSubmit blocks on
// either form; continue:false avoids the deprecation warning.

var codebuddyKinds = map[string]EventKind{
	"SessionStart":       KindSessionStart,
	"SessionEnd":         KindSessionEnd,
	"UserPromptSubmit":   KindPromptSubmitted,
	"PreToolUse":         KindToolPre,
	"PostToolUse":        KindToolPost,
	"PostToolUseFailure": KindToolError,
	"PermissionRequest":  KindPermission,
	"Stop":               KindStop,
	"SubagentStart":      KindSubagentStart,
	"SubagentStop":       KindSubagentStop,
	"PreCompact":         KindCompactPre,
	"PostCompact":        KindCompactPost,
	"Notification":       KindNotification,
	"FileChanged":        KindFileEdited,
	// PermissionDenied, StopFailure, Elicitation, TaskCreated, WorktreeCreate
	// and the rest arrive as KindOther with the native name and raw payload.
}

// codebuddyIn adds CodeBuddy's own keys to the Claude-shaped union.
type codebuddyIn struct {
	claudeIn
	CallID       string `json:"call_id"`
	Client       string `json:"client"`
	Version      string `json:"version"`
	GenerationID string `json:"generation_id"`
	Title        string `json:"title"`
}

// CodeBuddy runtime names as they appear in the payload's "client" field.
const (
	CodeBuddyClientCLI = "CLI"
	CodeBuddyClientIDE = "CodeBuddyIDE"
)

// codebuddyVariant maps the payload's client onto a Variant. VariantRemote
// (set by detectVariant from the hook's environment) wins: it is what tells a
// consumer the hook is not running on the user's desktop.
func codebuddyVariant(client string) Variant {
	switch client {
	case CodeBuddyClientIDE:
		return VariantIDE
	case CodeBuddyClientCLI:
		return VariantCLI
	}
	return VariantUnknown
}

func decodeCodeBuddy(v Variant, conf DetectionConfidence, now time.Time, payload []byte) (any, error) {
	var in codebuddyIn
	if err := json.Unmarshal(payload, &in); err != nil {
		return nil, err
	}
	kind, ok := codebuddyKinds[in.HookEventName]
	if !ok {
		kind = KindOther
	}
	if v == VariantUnknown {
		v = codebuddyVariant(in.Client)
	}
	if in.ToolUseID == "" {
		in.ToolUseID = in.CallID
	}
	if in.Message == "" {
		in.Message = in.Title
	}
	base := Event{
		Provider:            ProviderCodeBuddy,
		Variant:             v,
		NativeName:          in.HookEventName,
		Kind:                kind,
		Time:                now,
		DetectionConfidence: conf,
		Session: SessionInfo{
			ID:             in.SessionID,
			TurnID:         in.GenerationID,
			CWD:            in.CWD,
			WorkspaceRoots: rootsFor(in.CWD),
			TranscriptPath: in.TranscriptPath,
			Model:          in.Model,
			PermissionMode: in.PermissionMode,
		},
		Raw: json.RawMessage(payload),
	}
	// agent_type names the running agent ("cli", "craft", ...) on every event,
	// so only agent_id marks a subagent context.
	if in.AgentID != "" {
		base.Agent = &AgentInfo{ID: in.AgentID, Type: in.AgentType}
	}
	return buildClaudeShaped(base, &in.claudeIn), nil
}

func encodeCodeBuddy(base *Event, d decisionCore) (wireResponse, error) {
	switch base.Kind {
	case KindPermission:
		return encodeCodeBuddyPermission(base, d)
	case KindPromptSubmitted:
		if d.kind == DecisionBlockPrompt {
			return encodeCodeBuddyContinueFalse(base, d, d.reason)
		}
	case KindToolPost, KindToolError:
		if d.kind == DecisionFlagOutput {
			// decision:"block" is deprecated here and cannot undo the call;
			// the reason reaches the agent as added context instead.
			d.context = append([]string{d.reason}, d.context...)
			d.kind = DecisionObserved
			d.reason = ""
		}
	}
	return encodeClaude(base, d)
}

func encodeCodeBuddyContinueFalse(base *Event, d decisionCore, reason string) (wireResponse, error) {
	d.kind = DecisionNoDecision
	wire, err := encodeClaude(base, d)
	if err != nil {
		return wireResponse{}, err
	}
	out := map[string]any{}
	if err := json.Unmarshal(wire.Stdout, &out); err != nil {
		return wireResponse{}, err
	}
	out["continue"] = false
	if reason != "" {
		out["reason"] = reason
	}
	b, err := json.Marshal(out)
	if err != nil {
		return wireResponse{}, err
	}
	return wireResponse{Stdout: b}, nil
}

func encodeCodeBuddyPermission(base *Event, d decisionCore) (wireResponse, error) {
	if d.kind == DecisionAsk {
		// Must have been degraded by policy before reaching the codec.
		return wireResponse{}, ErrUnsupportedDecision
	}
	out := map[string]any{}
	switch d.kind {
	case DecisionAllow:
		out["hookSpecificOutput"] = map[string]any{
			"hookEventName": base.NativeName,
			"decision":      map[string]any{"behavior": "allow"},
		}
	case DecisionDeny:
		decision := map[string]any{"behavior": "deny"}
		if d.reason != "" {
			// The agent sees decision.message; a reason key is ignored.
			decision["message"] = d.reason
		}
		out["hookSpecificOutput"] = map[string]any{
			"hookEventName": base.NativeName,
			"decision":      decision,
		}
	}
	if d.systemMessage != "" {
		out["systemMessage"] = d.systemMessage
	}
	if d.stopAgent {
		out["continue"] = false
		if d.stopReason != "" {
			out["stopReason"] = d.stopReason
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return wireResponse{}, err
	}
	return wireResponse{Stdout: b}, nil
}
