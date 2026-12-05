package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type Policy struct{ ReadAllow, ReadDeny, WriteAllow, WriteDeny, WriteAsk, RunDeny, RunAsk, NetworkAllow, NetworkDeny []string }

func defaultPolicyValue() Policy {
	return Policy{
		ReadAllow: []string{"./**"}, ReadDeny: []string{"~/.ssh/**", "~/.aws/**", "*.env", ".env*", "*.pem", "~/.config/**", "~/.azure/**", "~/.kube/**"},
		WriteAllow: []string{"./**"}, WriteDeny: []string{"~/**", "/**"}, WriteAsk: []string{"../**"},
		RunDeny: []string{"rm -rf ~", "rm -rf /", "git reset --hard", "git clean -fd", "git restore .", "terraform destroy", "DROP DATABASE", "curl * | sh", "* --dangerously-skip-permissions", "* --yolo", "claude --dangerously-skip-permissions", "codex --yolo", "opencode --yolo"},
		RunAsk:  []string{"git push --force", "npm install *", "pip install *"}, NetworkAllow: []string{"github.com", "registry.npmjs.org", "api.anthropic.com", "claude.ai", "api.openai.com", "auth.openai.com", "chatgpt.com", "api.githubcopilot.com", "console.anthropic.com", "pypi.org", "files.pythonhosted.org"}, NetworkDeny: []string{"*"},
	}
}

func readPolicy(path string) (Policy, error) {
	p := defaultPolicyValue()
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	sections := map[string]*[]string{"read.allow": &p.ReadAllow, "read.deny": &p.ReadDeny, "write.allow": &p.WriteAllow, "write.deny": &p.WriteDeny, "write.ask": &p.WriteAsk, "run.deny": &p.RunDeny, "run.ask": &p.RunAsk, "network.allow": &p.NetworkAllow, "network.deny": &p.NetworkDeny}
	active := ""
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			active = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return p, fmt.Errorf("policy line %d: expected key = value", lineNo)
		}
		dest, exists := sections[active+"."+strings.TrimSpace(key)]
		if !exists {
			return p, fmt.Errorf("policy line %d: unknown setting", lineNo)
		}
		values, err := parseStringArray(strings.TrimSpace(val))
		if err != nil {
			return p, fmt.Errorf("policy line %d: %w", lineNo, err)
		}
		*dest = values
	}
	if err := scanner.Err(); err != nil {
		return p, err
	}
	return p, nil
}
func parseStringArray(s string) ([]string, error) {
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, fmt.Errorf("expected string array")
	}
	body := strings.TrimSpace(s[1 : len(s)-1])
	if body == "" {
		return []string{}, nil
	}
	var out []string
	var b strings.Builder
	quoted := false
	escaped := false
	for _, r := range body {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quoted {
			escaped = true
			continue
		}
		if r == '"' {
			quoted = !quoted
			continue
		}
		if r == ',' && !quoted {
			v := strings.TrimSpace(b.String())
			if v == "" {
				return nil, fmt.Errorf("empty array entry")
			}
			out = append(out, v)
			b.Reset()
			continue
		}
		if !quoted && r == '#' {
			break
		}
		b.WriteRune(r)
	}
	if quoted || escaped {
		return nil, fmt.Errorf("unterminated string")
	}
	if v := strings.TrimSpace(b.String()); v != "" {
		out = append(out, v)
	}
	return out, nil
}

func globMatch(pattern, value string) bool {
	pattern = filepath.ToSlash(pattern)
	value = filepath.ToSlash(value)
	if pattern == "*" || pattern == "**" {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		base := strings.TrimSuffix(pattern, "/**")
		return value == base || strings.HasPrefix(value, base+"/")
	}
	ok, _ := filepath.Match(pattern, value)
	return ok
}

var whitespace = regexp.MustCompile(`\s+`)

func hasPattern(cmd string, patterns []string) bool {
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		re := regexp.QuoteMeta(p)
		re = strings.ReplaceAll(re, `\*`, `. *`)
		re = strings.ReplaceAll(re, `. *`, `.*`)
		if matched, _ := regexp.MatchString(re, cmd); matched {
			return true
		}
	}
	return false
}

func writePolicy(path string, p Policy) error {
	var b strings.Builder
	sections := []struct {
		name   string
		values []string
	}{{"read.allow", p.ReadAllow}, {"read.deny", p.ReadDeny}, {"write.allow", p.WriteAllow}, {"write.deny", p.WriteDeny}, {"write.ask", p.WriteAsk}, {"run.deny", p.RunDeny}, {"run.ask", p.RunAsk}, {"network.allow", p.NetworkAllow}, {"network.deny", p.NetworkDeny}}
	current := ""
	for _, s := range sections {
		parts := strings.SplitN(s.name, ".", 2)
		if parts[0] != current {
			current = parts[0]
			fmt.Fprintf(&b, "[%s]\n", current)
		}
		fmt.Fprintf(&b, "%s = [", parts[1])
		for i, v := range s.values {
			if i > 0 {
				b.WriteString(", ")
			}
			quoted, _ := json.Marshal(v)
			b.Write(quoted)
		}
		b.WriteString("]\n")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(b.String()), 0600)
}
