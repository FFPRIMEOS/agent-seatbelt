package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	checks := []struct{ pattern, reason string }{{"rm\\s+-[a-z]*r[a-z]*f[a-z]*\\s+~", "would delete the home folder"}, {"rm\\s+-[a-z]*r[a-z]*f[a-z]*\\s+/($|\\s)", "would delete the filesystem"}, {"git\\s+reset\\s+--hard", "would discard uncommitted changes"}, {"git\\s+clean\\s+-[a-z]*f[a-z]*d", "would delete untracked files"}, {"git\\s+restore\\s+\\.", "would discard working tree changes"}, {"terraform\\s+destroy", "would destroy infrastructure"}, {"drop\\s+database", "would delete a database"}, {"--dangerously-skip-permissions", "agent permission bypass is blocked"}, {"--yolo", "agent permission bypass is blocked"}}
	for _, x := range checks {
		if ok, _ := regexp.MatchString(x.pattern, compact); ok {
			return Block, x.reason
		}
	}
	if strings.Contains(compact, "curl ") && strings.Contains(compact, "|") && (strings.Contains(compact, " sh") || strings.HasSuffix(compact, "|sh")) {
		return Block, "remote script execution is blocked"
	}
	if hasPattern(compact, activePolicy.RunDeny) {
		return Block, "command matches a blocked rule in policy.toml"
	}
	if strings.Contains(compact, "~/.ssh") || strings.Contains(compact, "~/.aws") || strings.Contains(compact, "~/.azure") || strings.Contains(compact, "~/.kube") || strings.Contains(compact, ".env") || strings.Contains(compact, ".pem") {
		return Block, "command accesses a protected credential or secret file"
	}
	if strings.Contains(compact, "rm -rf") && (strings.Contains(compact, "~/") || strings.Contains(compact, "~ ")) {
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
	if p, e := readPolicy(filepath.Join(config(), "policy.toml")); e == nil {
		activePolicy = p
	} else if !os.IsNotExist(e) {
		fmt.Fprintln(os.Stderr, "Invalid policy:", e)
		os.Exit(1)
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
		fmt.Println("Installed Claude Code and Codex protections.")
	case "hook":
		hook()
	case "edit":
		editor()
	case "undo":
		fmt.Println("No snapshots available yet.")
	default:
		usage()
	}
}
func usage() { fmt.Println("seatbelt <init|check|install|log|edit|undo>") }
func editor() {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return
	}
	defer ln.Close()
	addr := ln.Addr().String()
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_ = r.ParseForm()
			d, why := decide(r.FormValue("cmd"))
			fmt.Fprintf(w, "<p>%s - %s</p>", d, why)
		}
		fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><title>Agent Seatbelt</title><h1>Agent Seatbelt policy</h1><p>Policy file: ~/.config/seatbelt/policy.toml</p><form method="post"><input name="cmd" placeholder="Test a command"><button>Check</button></form><p>Core protections are enabled by default.</p>`)
	})
	go func() { _ = http.Serve(ln, nil) }()
	fmt.Println("Editor at http://" + addr)
	_ = exec.Command("xdg-open", "http://"+addr).Start()
	fmt.Println("Press Ctrl+C to stop.")
	select {}
}

const defaultPolicy = `[read]
allow = ["./**"]
deny = ["~/.ssh/**", "~/.aws/**", "*.env", "*.pem", "~/.config/**"]
[write]
allow = ["./**"]
deny = ["~/**", "/**"]
ask = ["../**"]
[run]
deny = ["rm -rf ~", "rm -rf /", "git reset --hard", "git clean -fd", "git restore .", "terraform destroy", "DROP DATABASE", "curl * | sh", "* --dangerously-skip-permissions", "* --yolo"]
ask = ["git push --force", "npm install *", "pip install *"]
[network]
allow = ["github.com", "registry.npmjs.org"]
deny = ["*"]
`
