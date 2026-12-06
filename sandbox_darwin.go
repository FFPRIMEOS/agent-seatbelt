//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func sandboxRun(args []string, oauth bool) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: seatbelt run -- <command> [args...]")
	}
	if err := authorizeRun(args); err != nil {
		return err
	}
	broker, err := startTCPNetworkBroker()
	if err != nil {
		return err
	}
	defer broker.close()
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	sessionHome, err := os.MkdirTemp("/tmp", "seatbelt-home-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(sessionHome)
	sessionHomeReal, err := filepath.EvalSymlinks(sessionHome)
	if err != nil {
		return err
	}
	if oauth {
		if err = copyOAuthConfig(home, sessionHome); err != nil {
			return fmt.Errorf("prepare temporary OAuth configuration: %w", err)
		}
	}
	if err = writePolicy(filepath.Join(sessionHome, ".config", "seatbelt", "policy.toml"), activePolicy); err != nil {
		return fmt.Errorf("prepare temporary Seatbelt policy: %w", err)
	}
	token, err := newSandboxInternalToken()
	if err != nil {
		return err
	}
	q := func(s string) string { return strconv.Quote(s) }
	usersRoot := filepath.Dir(home)
	cwdReal, _ := filepath.EvalSymlinks(cwd)
	rules := []string{
		"(version 1)",
		"(deny default)",
		"(allow process*)",
		"(allow sysctl-read)",
		"(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\") (global-name \"com.apple.system.notification_center\"))",
		"(allow file-read* (subpath \"/\"))",
		"(deny file-read* (subpath " + q(usersRoot) + "))",
		"(deny file-read* (subpath \"/System/Volumes/Data/Users\"))",
		"(deny file-write* (subpath " + q(usersRoot) + "))",
		"(deny file-write* (subpath \"/System/Volumes/Data/Users\"))",
		"(deny file-read* file-write* (subpath \"/Volumes\") (subpath \"/private/var/folders\") (subpath \"/tmp\") (subpath \"/private/tmp\"))",
		"(deny file-read* (subpath \"/root/.ssh\") (subpath \"/root/.aws\") (subpath \"/root/.azure\") (subpath \"/root/.kube\") (subpath \"/root/.config\") (subpath \"/var/lib/cloud\") (subpath \"/etc/kubernetes\") (subpath \"/etc/ssl/private\") (subpath \"/var/db/dslocal\") (subpath \"/private/var/db/dslocal\") (subpath \"/etc/ssh\") (subpath \"/private/etc/ssh\") (subpath \"/etc/security\") (subpath \"/private/etc/security\"))",
		"(allow file-read* (subpath " + q(cwd) + "))",
		"(allow file-write* (subpath " + q(cwd) + "))",
		"(allow file-read* (subpath " + q(sessionHome) + ") (subpath " + q(sessionHomeReal) + "))",
		"(allow file-write* (subpath " + q(sessionHome) + ") (subpath " + q(sessionHomeReal) + "))",
		"(allow file-write-data (literal \"/dev/null\"))",
		"(allow network-outbound (remote tcp " + q("localhost:"+strings.Split(broker.address, ":")[1]) + "))",
	}
	if cwdReal != "" && cwdReal != cwd {
		rules = append(rules, "(allow file-read* (subpath "+q(cwdReal)+"))", "(allow file-write* (subpath "+q(cwdReal)+"))")
	}
	secretFiles, secretDirs, err := deniedProjectPaths(cwd, activePolicy.ReadDeny)
	if err != nil {
		return err
	}
	for _, dir := range sandboxExecutableDirs(args[0]) {
		if !safeSandboxExecutableDir(home, dir) || inAnyPath(dir, secretDirs) || inAnyPath(dir, secretFiles) {
			continue
		}
		rules = append(rules, "(allow file-read* (subpath "+q(dir)+"))")
	}
	if gitDir := filepath.Join(cwd, ".git"); func() bool { info, e := os.Stat(gitDir); return e == nil && info.IsDir() }() {
		rules = append(rules, "(deny file-write* (subpath "+q(gitDir)+"))")
	}
	for _, dir := range secretDirs {
		rules = append(rules, "(deny file-read* (subpath "+q(dir)+"))", "(deny file-write* (subpath "+q(dir)+"))")
	}
	for _, file := range secretFiles {
		rules = append(rules, "(deny file-read* (literal "+q(file)+"))", "(deny file-write* (literal "+q(file)+"))")
	}
	profile := strings.Join(rules, "\n")
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	probe := exec.Command("/usr/bin/sandbox-exec", "-p", profile, exe, "__sandbox-probe", broker.address, token)
	probe.Env = setEnvironment(sandboxEnvironment(), "HOME", sessionHome)
	probe.Env = setEnvironment(probe.Env, "TMPDIR", sessionHome)
	probe.Env = setEnvironment(probe.Env, sandboxInternalTokenEnv, token)
	probe.Stdout = os.Stdout
	probe.Stderr = os.Stderr
	if err = probe.Run(); err != nil {
		return fmt.Errorf("macOS network sandbox self-test failed: %w", err)
	}
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", profile, args[0])
	cmd.Args = append(cmd.Args, args[1:]...)
	cmd.Env = proxyEnvironment(sandboxOnlineEnvironment(), "http://"+broker.address)
	cmd.Env = setEnvironment(cmd.Env, "HOME", sessionHome)
	cmd.Env = setEnvironment(cmd.Env, "TMPDIR", sessionHome)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func inAnyPath(path string, roots []string) bool {
	for _, root := range roots {
		rel, err := filepath.Rel(root, path)
		if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))) {
			return true
		}
	}
	return false
}

func safeSandboxExecutableDir(home, dir string) bool {
	rel, err := filepath.Rel(home, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return true
	}
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	return !sensitiveDirectory(first) && first != ".config"
}
func sandboxRunOffline(args []string) error {
	return fmt.Errorf("offline profile not implemented on macOS")
}

func sandboxChild(args []string) error { return fmt.Errorf("internal sandbox child is Linux-only") }
