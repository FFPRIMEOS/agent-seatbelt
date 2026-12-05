package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func writeJSON(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}
func installHooks() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return err
	}
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	settings := map[string]any{}
	if data, e := os.ReadFile(settingsPath); e == nil {
		if e = json.Unmarshal(data, &settings); e != nil {
			return fmt.Errorf("read Claude settings: %w", e)
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	hooks, _ := settings["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	pre, _ := hooks["PreToolUse"].([]any)
	for _, entry := range pre {
		if m, ok := entry.(map[string]any); ok {
			if h, ok := m["hooks"].([]any); ok {
				for _, v := range h {
					if x, ok := v.(map[string]any); ok && strings.Contains(fmt.Sprint(x["command"]), "seatbelt hook claude") {
						return writeJSON(settingsPath, settings)
					}
				}
			}
		}
	}
	pre = append(pre, map[string]any{"matcher": "Bash", "hooks": []any{map[string]any{"type": "command", "command": fmt.Sprintf("%q hook claude", binary)}}})
	hooks["PreToolUse"] = pre
	settings["hooks"] = hooks
	if err = writeJSON(settingsPath, settings); err != nil {
		return err
	}
	codexRules := filepath.Join(home, ".codex", "rules", "seatbelt.rules")
	if err = os.MkdirAll(filepath.Dir(codexRules), 0700); err != nil {
		return err
	}
	old, _ := os.ReadFile(codexRules)
	startMarker, endMarker := "# Agent Seatbelt managed rules", "# End Agent Seatbelt managed rules"
	managed := startMarker + "\n" + codexRuleText(activePolicy) + endMarker + "\n"
	content := string(old)
	if start := strings.Index(content, startMarker); start >= 0 {
		if end := strings.Index(content[start:], endMarker); end >= 0 {
			content = content[:start] + content[start+end+len(endMarker):]
		}
	}
	content = strings.TrimRight(content, "\n")
	if content != "" {
		content += "\n\n"
	}
	content += managed
	if err = os.WriteFile(codexRules, []byte(content), 0600); err != nil {
		return err
	}
	return nil
}
func codexRuleText(p Policy) string {
	var out strings.Builder
	for _, group := range []struct {
		patterns []string
		decision string
	}{{p.RunDeny, "forbidden"}, {p.RunAsk, "prompt"}} {
		for _, raw := range group.patterns {
			tokens := strings.Fields(raw)
			var prefix []string
			for _, t := range tokens {
				if strings.Contains(t, "*") {
					break
				}
				prefix = append(prefix, t)
			}
			if len(prefix) == 0 {
				continue
			}
			quoted, _ := json.Marshal(prefix)
			fmt.Fprintf(&out, "prefix_rule(pattern=%s, decision=%q, justification=%q)\n", quoted, group.decision, "Managed by Agent Seatbelt policy.toml")
		}
	}
	return out.String()
}
func hook() {
	if len(os.Args) < 3 || os.Args[2] != "claude" {
		fmt.Fprintln(os.Stderr, "usage: seatbelt hook claude")
		os.Exit(2)
	}
	var input struct {
		ToolName  string         `json:"tool_name"`
		ToolInput map[string]any `json:"tool_input"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if input.ToolName != "Bash" {
		return
	}
	command, _ := input.ToolInput["command"].(string)
	d, reason := decide(command)
	logDecision(command, d, reason)
	switch d {
	case Block:
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"decision": "block", "reason": reason})
	case Ask:
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": reason}})
	}
}
