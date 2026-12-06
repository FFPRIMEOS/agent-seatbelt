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
	sessionHome, err := os.MkdirTemp("", "seatbelt-home-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(sessionHome)
	if oauth {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		if err = copyOAuthConfig(home, sessionHome); err != nil {
			return fmt.Errorf("prepare temporary OAuth configuration: %w", err)
		}
	}
	q := func(s string) string { return strconv.Quote(s) }
	rules := []string{"(version 1)", "(deny default)", "(allow process*)", "(allow sysctl-read)", "(allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/etc\") (subpath \"/dev\"))", "(allow file-read* (subpath " + q(cwd) + "))", "(allow file-write* (subpath " + q(cwd) + "))", "(allow file-read* (subpath \"/tmp\"))", "(allow file-write* (subpath \"/tmp\"))", "(allow file-write-data (literal \"/dev/null\"))", "(allow network-outbound (remote tcp " + q("localhost:"+strings.Split(broker.address, ":")[1]) + "))"}
	if gitDir := filepath.Join(cwd, ".git"); func() bool { info, e := os.Stat(gitDir); return e == nil && info.IsDir() }() {
		rules = append(rules, "(deny file-write* (subpath "+q(gitDir)+"))")
	}
	secretFiles, secretDirs, err := deniedProjectPaths(cwd, activePolicy.ReadDeny)
	if err != nil {
		return err
	}
	for _, dir := range secretDirs {
		rules = append(rules, "(deny file-read* (subpath "+q(dir)+"))", "(deny file-write* (subpath "+q(dir)+"))")
	}
	for _, file := range secretFiles {
		rules = append(rules, "(deny file-read* (literal "+q(file)+"))", "(deny file-write* (literal "+q(file)+"))")
	}

	for _, dir := range sandboxExecutableDirs(args[0]) {
		rules = append(rules, "(allow file-read* (subpath "+q(dir)+"))")
	}

	profile := strings.Join(rules, "\n")
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	probe := exec.Command("/usr/bin/sandbox-exec", "-p", profile, exe, "__sandbox-probe", broker.address)
	probe.Env = setEnvironment(sandboxEnvironment(), "HOME", sessionHome)
	probe.Env = setEnvironment(probe.Env, "TMPDIR", sessionHome)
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
func sandboxRunOffline(args []string) error {
	return fmt.Errorf("offline profile not implemented on macOS")
}

func sandboxChild(args []string) error { return fmt.Errorf("internal sandbox child is Linux-only") }
