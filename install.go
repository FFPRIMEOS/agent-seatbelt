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
	pre = append(pre, map[string]any{"matcher": "Bash|Read|Write|Edit", "hooks": []any{map[string]any{"type": "command", "command": fmt.Sprintf("%q hook claude", binary)}}})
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
	return installOpenCodeRules(home)
}

type openCodePermission struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"`
}

func installOpenCodeRules(home string) error {
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	config := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err = json.Unmarshal(data, &config); err != nil {
			return fmt.Errorf("read OpenCode config: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	permissions := []openCodePermission{}
	if raw, ok := config["permissions"].([]any); ok {
		for _, item := range raw {
			data, _ := json.Marshal(item)
			var rule openCodePermission
			if json.Unmarshal(data, &rule) == nil && rule.Action != "" && rule.Resource != "" && rule.Effect != "" {
				permissions = append(permissions, rule)
			}
		}
	}
	managed := openCodePermissionRules(activePolicy)
	managedSet := make(map[openCodePermission]bool, len(managed))
	for _, rule := range managed {
		managedSet[rule] = true
	}
	filtered := permissions[:0]
	for _, rule := range permissions {
		if !managedSet[rule] {
			filtered = append(filtered, rule)
		}
	}
	permissions = filtered
	permissions = append(permissions, managed...)
	if _, exists := config["$schema"]; !exists {
		config["$schema"] = "https://opencode.ai/config.json"
	}
	config["permissions"] = permissions
	return writeJSON(path, config)
}

func openCodePermissionRules(p Policy) []openCodePermission {
	var out []openCodePermission
	add := func(action, resource, effect string) {
		out = append(out, openCodePermission{Action: action, Resource: resource, Effect: effect})
	}
	add("external_directory", "*", "ask")
	if len(p.ReadAllow) > 0 {
		add("read", "*", "allow")
	}
	if len(p.WriteAllow) > 0 {
		add("edit", "*", "allow")
	}
	add("shell", "*", "ask")
	for _, raw := range p.RunDeny {
		add("shell", opencodeCommandPattern(raw), "deny")
	}
	for _, raw := range p.RunAsk {
		add("shell", opencodeCommandPattern(raw), "ask")
	}
	for _, raw := range p.ReadDeny {
		add("read", opencodePathPattern(raw), "deny")
	}
	for _, raw := range p.WriteDeny {
		add("edit", opencodePathPattern(raw), "deny")
	}
	for _, raw := range p.WriteAsk {
		add("edit", opencodePathPattern(raw), "ask")
	}
	return out
}

func opencodeCommandPattern(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if !strings.HasSuffix(pattern, "*") {
		pattern += "*"
	}
	return pattern
}

func opencodePathPattern(pattern string) string {
	pattern = filepath.ToSlash(strings.TrimSpace(pattern))
	if strings.HasPrefix(pattern, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			pattern = filepath.ToSlash(filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(pattern, "~/"))))
		}
	}
	pattern = strings.ReplaceAll(pattern, "**/", "*/")
	return pattern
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
		path, _ := input.ToolInput["file_path"].(string)
		d, reason := decideFile(input.ToolName, path)
		logDecision(input.ToolName+" "+path, d, reason)
		if d == Allow && (input.ToolName == "Write" || input.ToolName == "Edit") {
			if wd, err := os.Getwd(); err == nil {
				if _, err = createSnapshot(wd); err != nil {
					_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"decision": "block", "reason": "could not create safety snapshot: " + err.Error()})
					return
				}
			}
		}
		if d == Block {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"decision": "block", "reason": reason})
		} else if d == Ask {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": reason}})
		}
		return
	}
	command, _ := input.ToolInput["command"].(string)
	d, reason := decide(command)
	if d != Block && shouldSnapshot(command) {
		wd, err := os.Getwd()
		if err == nil {
			if _, err = createSnapshot(wd); err != nil {
				_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"decision": "block", "reason": "could not create safety snapshot: " + err.Error()})
				return
			}
		}
	}
	logDecision(command, d, reason)
	switch d {
	case Block:
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"decision": "block", "reason": reason})
	case Ask:
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": reason}})
	}
}

func decideFile(tool, path string) (Decision, string) {
	if tool != "Read" && tool != "Write" && tool != "Edit" {
		return Allow, "tool is not a file access"
	}
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	expanded := strings.Replace(path, "~", home, 1)
	if !filepath.IsAbs(expanded) {
		expanded = filepath.Join(cwd, expanded)
	}
	expanded, _ = filepath.Abs(expanded)
	rel, err := filepath.Rel(cwd, expanded)
	if err != nil {
		rel = expanded
	}
	rel = filepath.ToSlash(rel)
	inside := rel != ".." && !strings.HasPrefix(rel, "../") && !filepath.IsAbs(rel)
	matches := func(pattern string) bool {
		pattern = filepath.ToSlash(pattern)
		if strings.HasPrefix(pattern, "~/") {
			return globMatch(strings.Replace(pattern, "~", home, 1), expanded)
		}
		if strings.HasPrefix(pattern, "./") {
			if !inside {
				return false
			}
			pattern = strings.TrimPrefix(pattern, "./")
		}
		if filepath.IsAbs(pattern) {
			return globMatch(pattern, expanded)
		}
		return globMatch(pattern, rel)
	}
	if tool == "Read" {
		for _, p := range activePolicy.ReadDeny {
			if matches(p) {
				return Block, "reading this path is denied by policy.toml"
			}
		}
		for _, p := range activePolicy.ReadAllow {
			if matches(p) {
				return Allow, "file read is allowed by policy.toml"
			}
		}
		return Block, "reading paths outside the allowed policy is blocked"
	}
	if !inside {
		for _, p := range activePolicy.WriteAsk {
			if matches(p) || strings.HasPrefix(rel, "../") {
				return Ask, "writing outside the project needs approval"
			}
		}
		return Block, "writes outside the project are denied by default"
	}
	allowed := false
	for _, p := range activePolicy.WriteAllow {
		if matches(p) {
			allowed = true
			break
		}
	}
	if allowed {
		return Allow, "project writes are allowed by policy"
	}
	for _, p := range activePolicy.WriteDeny {
		if matches(p) {
			return Block, "writing this path is denied by policy.toml"
		}
	}
	return Ask, "write path is not explicitly allowed by policy"
}
