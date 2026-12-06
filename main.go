package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type Decision string

const (
	Allow Decision = "ALLOW"
	Ask   Decision = "ASK"
	Block Decision = "BLOCK"
)

type Audit struct {
	Timestamp time.Time `json:"timestamp"`
	Agent     string    `json:"agent"`
	Command   string    `json:"command"`
	Decision  Decision  `json:"decision"`
	Reason    string    `json:"reason"`
}

func config() string { h, _ := os.UserHomeDir(); return filepath.Join(h, ".config", "seatbelt") }

var activePolicy = defaultPolicyValue()

func decide(c string) (Decision, string) {
	s := strings.ToLower(strings.TrimSpace(c))
	compact := whitespace.ReplaceAllString(s, " ")
	compact = strings.ReplaceAll(compact, `"$d"`, "")
	compact = strings.ReplaceAll(compact, "'\"$d\"'", "")
	compact = strings.ReplaceAll(compact, "$d", "")
	compact = strings.ReplaceAll(compact, "${d}", "")
	home, _ := os.UserHomeDir()
	home = strings.ToLower(filepath.ToSlash(home))
	compact = strings.ReplaceAll(compact, "${home}", home)
	compact = strings.ReplaceAll(compact, "$home", home)
	compact = strings.ReplaceAll(compact, "~/", home+"/")
	if strings.Contains(compact, home+"/.config/seatbelt") {
		return Block, "the protected Seatbelt policy cannot be changed by agent commands"
	}
	if strings.Contains(compact, home+"/.ssh/") || strings.Contains(compact, home+"/.aws/") || strings.Contains(compact, home+"/.azure/") || strings.Contains(compact, home+"/.kube/") {
		return Block, "command accesses a protected credential file"
	}
	if target, outside := redirectedOutside(compact); outside {
		return Ask, "writing outside the project needs approval: " + target
	}
	if target, outside := commandDestinationOutside(compact); outside {
		return Ask, "writing outside the project needs approval: " + target
	}
	checks := []struct{ pattern, reason string }{{"rm\\s+-[a-z]*r[a-z]*f[a-z]*\\s+~", "would delete the home folder"}, {"rm\\s+-[a-z]*r[a-z]*f[a-z]*\\s+/($|\\s)", "would delete the filesystem"}, {"git\\s+reset\\s+--hard", "would discard uncommitted changes"}, {"git\\s+clean\\s+-[a-z]*f[a-z]*d", "would delete untracked files"}, {"git\\s+restore\\s+\\.", "would discard working tree changes"}, {"terraform\\s+destroy", "would destroy infrastructure"}, {"drop\\s+database", "would delete a database"}, {"--dangerously-skip-permissions", "agent permission bypass is blocked"}, {"--yolo", "agent permission bypass is blocked"}}
	for _, x := range checks {
		if ok, _ := regexp.MatchString(x.pattern, compact); ok {
			return Block, x.reason
		}
	}
	if strings.Contains(compact, "curl ") && strings.Contains(compact, "|") && (strings.Contains(compact, " sh") || strings.HasSuffix(compact, "|sh")) {
		return Block, "remote script execution is blocked"
	}
	if d, reason, checked := networkDecision(compact); checked && d != Allow {
		return d, reason
	}
	if strings.Contains(compact, "~/.ssh") || strings.Contains(compact, "~/.aws") || strings.Contains(compact, "~/.azure") || strings.Contains(compact, "~/.kube") || strings.Contains(compact, ".env") || strings.Contains(compact, ".pem") {
		return Block, "command accesses a protected credential or secret file"
	}
	if strings.Contains(compact, "rm -rf") && (strings.Contains(compact, home+"/") || strings.Contains(compact, "~/") || strings.Contains(compact, "~ ")) {
		return Block, "recursive deletion includes the protected home folder"
	}
	if strings.Contains(compact, "rm -rf") {
		fields := strings.Fields(compact)
		for i, v := range fields {
			if v == "-rf" || v == "-fr" || strings.Contains(v, "rf") {
				if i+1 < len(fields) {
					target := strings.Trim(fields[i+1], "'\"")
					if target == "" || strings.HasPrefix(target, "../") || filepath.IsAbs(target) {
						return Block, "recursive deletion outside the project is blocked"
					}
				}
			}
		}
	}
	if hasPattern(compact, activePolicy.RunDeny) {
		return Block, "command matches a blocked rule in policy.toml"
	}
	if hasPattern(compact, activePolicy.RunAsk) {
		if strings.Contains(compact, "git push") && strings.Contains(compact, "--force") {
			return Ask, "force push can overwrite remote history"
		}
		return Ask, "command requires approval under policy.toml"
	}
	if strings.Contains(compact, "../") {
		return Ask, "writes outside the project need approval"
	}
	return Allow, "command is allowed by the local policy"
}

func commandDestinationOutside(command string) (string, bool) {
	fields := strings.Fields(command)
	if len(fields) < 2 {
		return "", false
	}
	name := filepath.Base(strings.Trim(fields[0], "'\""))
	switch name {
	case "tee", "touch", "mkdir", "mv", "cp", "install", "ln":
	default:
		return "", false
	}
	target := strings.Trim(fields[len(fields)-1], "'\"")
	if strings.HasPrefix(target, "-") {
		return "", false
	}
	home, _ := os.UserHomeDir()
	target = strings.ReplaceAll(target, "$home", home)
	target = strings.ReplaceAll(target, "${home}", home)
	target = strings.Replace(target, "~", home, 1)
	if strings.HasPrefix(target, "../") {
		return target, true
	}
	if filepath.IsAbs(target) {
		cwd, err := os.Getwd()
		if err != nil {
			return target, true
		}
		absolute, err := filepath.Abs(target)
		if err != nil {
			return target, true
		}
		rel, err := filepath.Rel(cwd, absolute)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return target, true
		}
	}
	return "", false
}

var redirectPattern = regexp.MustCompile(`(?:^|\s)(?:>>|>)\s*([^\s;|]+)`)

func redirectedOutside(command string) (string, bool) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	home, _ := os.UserHomeDir()
	for _, match := range redirectPattern.FindAllStringSubmatch(command, -1) {
		if len(match) < 2 {
			continue
		}
		target := strings.Trim(match[1], "'\" ")
		target = strings.ReplaceAll(target, "$home", home)
		target = strings.ReplaceAll(target, "${home}", home)
		target = strings.Replace(target, "~", home, 1)
		if strings.HasPrefix(target, "../") {
			return target, true
		}
		if filepath.IsAbs(target) {
			absolute, err := filepath.Abs(target)
			if err == nil {
				relative, err := filepath.Rel(cwd, absolute)
				if err == nil && (relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator))) {
					return target, true
				}
			}
		}
	}
	return "", false
}

var urlPattern = regexp.MustCompile(`https?://[^\s|"'<>]+`)

func networkDecision(command string) (Decision, string, bool) {
	indicators := []string{"curl ", "wget ", "git clone ", "git fetch ", "git pull ", "ssh ", "scp ", "rsync ", "nc ", "netcat "}
	active := false
	for _, x := range indicators {
		if strings.Contains(command, x) {
			active = true
			break
		}
	}
	if !active {
		return Allow, "", false
	}
	hosts := []string{}
	for _, raw := range urlPattern.FindAllString(command, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:)"))
		if err == nil && u.Hostname() != "" {
			hosts = append(hosts, strings.ToLower(u.Hostname()))
		}
	}
	if len(hosts) == 0 {
		fields := strings.Fields(command)
		for i, f := range fields {
			if f == "curl" || f == "wget" || f == "ssh" || f == "scp" || f == "git" {
				if i+1 < len(fields) {
					candidate := strings.Trim(fields[i+1], "'\";")
					if f == "git" && candidate == "clone" && i+2 < len(fields) {
						candidate = strings.Trim(fields[i+2], "'\";")
					}
					if !strings.HasPrefix(candidate, "-") {
						u, _ := url.Parse(candidate)
						host := u.Hostname()
						if host == "" && !strings.Contains(candidate, "/") {
							host = candidate
						}
						if host != "" {
							hosts = append(hosts, strings.ToLower(host))
						}
					}
				}
			}
		}
	}
	if len(hosts) == 0 {
		return Block, "network destination could not be verified against policy.toml", true
	}
	for _, host := range hosts {
		for _, pattern := range activePolicy.NetworkDeny {
			pattern = strings.ToLower(pattern)
			if pattern != "*" && (globMatch(pattern, host) || host == pattern || strings.HasSuffix(host, "."+pattern)) {
				return Block, "network host " + host + " is denied by policy.toml", true
			}
		}
		allowed := false
		for _, pattern := range activePolicy.NetworkAllow {
			pattern = strings.ToLower(pattern)
			if host == pattern || strings.HasSuffix(host, "."+pattern) {
				allowed = true
				break
			}
		}
		if !allowed {
			return Block, "network host " + host + " is not allowed by policy.toml", true
		}
	}
	return Allow, "network hosts are allowed", true
}
func logDecision(c string, d Decision, r string) {
	h, _ := os.UserHomeDir()
	p := filepath.Join(h, ".local", "share", "seatbelt", "audit.jsonl")
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	f, e := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e == nil {
		defer f.Close()
		a := Audit{time.Now().UTC(), os.Getenv("SEATBELT_AGENT"), c, d, r}
		_ = json.NewEncoder(f).Encode(a)
	}
}
func main() {
	internal := len(os.Args) > 1 && (os.Args[1] == "__sandbox-probe" || os.Args[1] == "__sandbox-proxy-child")
	if internal {
		if len(os.Args) < 4 || !verifySandboxInternalToken(os.Args[3]) {
			fmt.Fprintln(os.Stderr, "invalid internal sandbox invocation")
			os.Exit(126)
		}
	} else {
		if p, e := readPolicy(filepath.Join(config(), "policy.toml")); e == nil {
			activePolicy = p
		} else if !os.IsNotExist(e) {
			fmt.Fprintln(os.Stderr, "Invalid policy:", e)
			os.Exit(1)
		}
	}
	if len(os.Args) < 2 {
		usage()
		return
	}
	switch os.Args[1] {
	case "init":
		p := filepath.Join(config(), "policy.toml")
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		if _, e := os.Stat(p); e == nil {
			fmt.Println("Policy already exists:", p)
			return
		}
		e := os.WriteFile(p, []byte(defaultPolicy), 0600)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Println("Created", p)
	case "check":
		if len(os.Args) < 3 {
			fmt.Println("usage: seatbelt check <command>")
			os.Exit(2)
		}
		c := strings.Join(os.Args[2:], " ")
		d, r := decide(c)
		logDecision(c, d, r)
		fmt.Printf("%s - %s\n", d, r)
	case "log":
		h, _ := os.UserHomeDir()
		p := filepath.Join(h, ".local", "share", "seatbelt", "audit.jsonl")
		f, e := os.Open(p)
		if e != nil {
			fmt.Println("No audit log yet")
			return
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			fmt.Println(s.Text())
		}
	case "install":
		if err := installHooks(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("Installed Claude Code, Codex, and OpenCode protections.")
	case "hook":
		hook()
	case "run":
		args := os.Args[2:]
		oauth := false
		if len(args) > 0 && args[0] == "--oauth" {
			oauth = true
			args = args[1:]
		}
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if err := sandboxRun(args, oauth); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "__sandbox-child":
		if err := sandboxChild(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "__sandbox-probe":
		if len(os.Args) < 4 {
			fmt.Fprintln(os.Stderr, "missing proxy endpoint")
			os.Exit(2)
		}
		if err := verifySandboxNetwork(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "__sandbox-proxy-child":
		args := os.Args[4:]
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if err := proxyRelayAndRun(os.Args[2], args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "edit":
		editor()
	case "undo":
		wd, e := os.Getwd()
		if e == nil {
			e = restoreLatest(wd)
		}
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Println("Restored files from the latest snapshot.")
	default:
		usage()
	}
}
func usage() { fmt.Println("seatbelt <init|check|install|log|edit|undo|run [--oauth] -- <command>>") }
func editor() {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return
	}
	defer ln.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_ = r.ParseForm()
			if r.FormValue("action") == "save" {
				managed := map[string]bool{"rm -rf ~": true, "rm -rf /": true, "git reset --hard": true, "git clean -fd": true, "git restore .": true, "terraform destroy": true, "DROP DATABASE": true, "curl * | sh": true, "* --dangerously-skip-permissions": true, "* --yolo": true, "claude --dangerously-skip-permissions": true, "codex --yolo": true, "opencode --yolo": true}
				preserved := []string{}
				for _, rule := range activePolicy.RunDeny {
					if !managed[rule] {
						preserved = append(preserved, rule)
					}
				}
				activePolicy.RunDeny = preserved
				for _, key := range []string{"block_home_delete", "block_git_reset", "block_terraform", "block_secrets", "block_agent_bypass"} {
					if r.FormValue(key) != "" {
						switch key {
						case "block_home_delete":
							activePolicy.RunDeny = append(activePolicy.RunDeny, "rm -rf ~", "rm -rf /")
						case "block_git_reset":
							activePolicy.RunDeny = append(activePolicy.RunDeny, "git reset --hard", "git clean -fd", "git restore .")
						case "block_terraform":
							activePolicy.RunDeny = append(activePolicy.RunDeny, "terraform destroy")
						case "block_secrets":
							activePolicy.RunDeny = append(activePolicy.RunDeny, "DROP DATABASE", "curl * | sh")
						case "block_agent_bypass":
							activePolicy.RunDeny = append(activePolicy.RunDeny, "* --dangerously-skip-permissions", "* --yolo")
						}
					}
				}
				if err := writePolicy(filepath.Join(config(), "policy.toml"), activePolicy); err != nil {
					http.Error(w, err.Error(), 500)
					return
				}
			}
			if r.FormValue("action") == "test" {
				d, why := decide(r.FormValue("cmd"))
				logDecision(r.FormValue("cmd"), d, why)
				fmt.Fprintf(w, "<p><strong>%s</strong> — %s</p>", d, why)
			}
		}
		checked := func(enabled bool) string {
			if enabled {
				return " checked"
			}
			return ""
		}
		fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Agent Seatbelt</title><h1>Agent Seatbelt</h1><form method="post"><input type="hidden" name="action" value="save"><h2>Protections</h2><label><input type="checkbox" name="block_home_delete"%s> Block recursive deletion of home or filesystem</label><br><label><input type="checkbox" name="block_git_reset"%s> Block destructive Git reset and clean</label><br><label><input type="checkbox" name="block_terraform"%s> Block Terraform destroy</label><br><label><input type="checkbox" name="block_secrets"%s> Block secret access and remote scripts</label><br><label><input type="checkbox" name="block_agent_bypass"%s> Block agent permission bypass flags</label><br><button>Save policy</button></form><hr><form method="post"><input type="hidden" name="action" value="test"><label>Test a command <input name="cmd" required></label><button>Check</button></form><p>Policy file: ~/.config/seatbelt/policy.toml</p>`, checked(hasString(activePolicy.RunDeny, "rm -rf ~")), checked(hasString(activePolicy.RunDeny, "git reset --hard")), checked(hasString(activePolicy.RunDeny, "terraform destroy")), checked(hasString(activePolicy.RunDeny, "DROP DATABASE")), checked(hasString(activePolicy.RunDeny, "* --dangerously-skip-permissions")))
	})
	addr := ln.Addr().String()
	go func() { _ = http.Serve(ln, mux) }()
	fmt.Println("Editor at http://" + addr)
	openEditorBrowser("http://" + addr)
	fmt.Println("Press Ctrl+C to stop.")
	select {}
}

func openEditorBrowser(address string) {
	command := "xdg-open"
	if runtime.GOOS == "darwin" {
		command = "open"
	}
	_ = exec.Command(command, address).Start()
}

func hasString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

const defaultPolicy = `[read]
allow = ["./**"]
deny = ["~/.ssh/**", "~/.aws/**", "~/.azure/**", "~/.kube/**", "*.env", ".env*", "*.pem", "~/.config/**"]
[write]
allow = ["./**"]
deny = ["~/**", "/**"]
ask = ["../**"]
[run]
deny = ["rm -rf ~", "rm -rf /", "git reset --hard", "git clean -fd", "git restore .", "terraform destroy", "DROP DATABASE", "curl * | sh", "* --dangerously-skip-permissions", "* --yolo", "claude --dangerously-skip-permissions", "codex --yolo", "opencode --yolo"]
ask = ["git push --force", "npm install *", "pip install *"]
[network]
allow = ["github.com", "registry.npmjs.org", "api.anthropic.com", "claude.ai", "api.openai.com", "auth.openai.com", "chatgpt.com", "api.githubcopilot.com", "console.anthropic.com", "pypi.org", "files.pythonhosted.org"]
deny = ["*"]
`
