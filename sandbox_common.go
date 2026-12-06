package main

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const sandboxOAuthCopyLimit = 64 << 20
const sandboxInternalTokenEnv = "SEATBELT_INTERNAL_TOKEN"

func newSandboxInternalToken() (string, error) {
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(token[:]), nil
}

func verifySandboxInternalToken(candidate string) bool {
	expected := os.Getenv(sandboxInternalTokenEnv)
	return len(expected) == 64 && len(candidate) == len(expected) && subtle.ConstantTimeCompare([]byte(expected), []byte(candidate)) == 1
}

func copyOAuthConfig(home, destination string) error {
	paths := []string{".claude", ".codex", filepath.Join(".config", "opencode"), filepath.Join(".local", "share", "opencode")}
	total := int64(0)
	for _, rel := range paths {
		source := filepath.Join(home, rel)
		if _, err := os.Stat(source); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			relPath, err := filepath.Rel(home, path)
			if err != nil {
				return err
			}
			target := filepath.Join(destination, relPath)
			if entry.IsDir() {
				return os.MkdirAll(target, 0700)
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			total += info.Size()
			if total > sandboxOAuthCopyLimit {
				return fmt.Errorf("OAuth configuration exceeds %d MiB", sandboxOAuthCopyLimit>>20)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return err
			}
			in, err := os.Open(path)
			if err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
			if err != nil {
				_ = in.Close()
				return err
			}
			_, copyErr := io.Copy(out, in)
			closeIn, closeOut := in.Close(), out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeIn != nil {
				return closeIn
			}
			return closeOut
		}); err != nil {
			return err
		}
	}
	return nil
}

func authorizeRun(args []string) error {
	command := strings.Join(args, " ")
	decision, reason := decide(command)
	logDecision(command, decision, reason)
	switch decision {
	case Block:
		return fmt.Errorf("BLOCK - %s", reason)
	case Ask:
		fmt.Fprintf(os.Stderr, "ASK - %s. Run anyway? [y/N] ", reason)
		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && len(answer) == 0 {
			return fmt.Errorf("approval required")
		}
		if !strings.EqualFold(strings.TrimSpace(answer), "y") {
			return fmt.Errorf("command not approved")
		}
	}
	if shouldSnapshot(command) {
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		if _, err = createSnapshot(cwd); err != nil {
			return fmt.Errorf("safety snapshot failed: %w", err)
		}
	}
	return nil
}

func sandboxEnvironment() []string {
	allowed := map[string]bool{"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "SHELL": true, "TERM": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true, "TZ": true, "PWD": true}
	var result []string
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if ok && (allowed[key] || strings.HasPrefix(key, "LC_")) {
			result = append(result, entry)
		}
	}
	return append(result, "TMPDIR=/tmp")
}

func sandboxOnlineEnvironment() []string {
	env := sandboxEnvironment()
	allowed := map[string]bool{"ANTHROPIC_API_KEY": true, "OPENAI_API_KEY": true, "CODEX_API_KEY": true, "GEMINI_API_KEY": true, "OPENROUTER_API_KEY": true, "ANTHROPIC_BASE_URL": true, "OPENAI_BASE_URL": true}
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if ok && allowed[key] {
			env = append(env, entry)
		}
	}
	return env
}

func proxyEnvironment(env []string, proxyURL string) []string {
	return append(env, "HTTP_PROXY="+proxyURL, "HTTPS_PROXY="+proxyURL, "ALL_PROXY="+proxyURL, "http_proxy="+proxyURL, "https_proxy="+proxyURL, "all_proxy="+proxyURL, "NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1")
}

func sandboxExecutableDirs(command string) []string {
	seen := map[string]bool{}
	var dirs []string
	add := func(path string) {
		if !filepath.IsAbs(path) {
			return
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			path = resolved
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return
		}
		info, err := os.Stat(absolute)
		if err != nil {
			return
		}
		if !info.IsDir() {
			absolute = filepath.Dir(absolute)
		}
		if !seen[absolute] {
			seen[absolute] = true
			dirs = append(dirs, absolute)
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		add(dir)
	}
	if executable, err := exec.LookPath(command); err == nil {
		add(executable)
	}
	return dirs
}
func setEnvironment(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return append(out, prefix+value)
}

func deniedProjectPaths(root string, patterns []string) ([]string, []string, error) {
	var files, dirs []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "vendor", ".toolchain":
				return filepath.SkipDir
			}
			if sensitiveDirectory(entry.Name()) {
				dirs = append(dirs, path)
				return filepath.SkipDir
			}
		}
		if !entry.IsDir() && sensitiveFile(entry.Name()) {
			files = append(files, path)
			return nil
		}
		for _, pattern := range patterns {
			pattern = strings.TrimPrefix(filepath.ToSlash(pattern), "./")
			if strings.HasPrefix(pattern, "~/") {
				continue
			}
			if policyPathMatch(pattern, rel) {
				if entry.IsDir() {
					dirs = append(dirs, path)
					return filepath.SkipDir
				}
				files = append(files, path)
				break
			}
		}
		return nil
	})
	return files, dirs, err
}
func sensitiveDirectory(name string) bool {
	switch strings.ToLower(name) {
	case ".ssh", ".aws", ".azure", ".kube":
		return true
	}
	return false
}
func sensitiveFile(name string) bool {
	base := strings.ToLower(name)
	if strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".pem") || base == "id_rsa" || strings.HasPrefix(base, "id_rsa_") || base == "id_ed25519" || base == "credentials.json" {
		return true
	}
	return false
}
func policyPathMatch(pattern, path string) bool {
	pattern = filepath.ToSlash(pattern)
	path = filepath.ToSlash(path)
	if strings.Contains(pattern, "**/") {
		pattern = strings.ReplaceAll(pattern, "**/", "")
	}
	if globMatch(pattern, path) {
		return true
	}
	if !strings.Contains(pattern, "/") {
		matched, _ := filepath.Match(pattern, filepath.Base(path))
		return matched
	}
	return false
}
