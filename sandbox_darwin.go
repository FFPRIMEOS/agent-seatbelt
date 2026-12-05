//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func sandboxRun(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: seatbelt run -- <command> [args...]")
	}
	if err := authorizeRun(args); err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	q := func(s string) string { return strconv.Quote(s) }
	profile := strings.Join([]string{"(version 1)", "(deny default)", "(allow process*)", "(allow sysctl-read)", "(allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/etc\") (subpath \"/dev\"))", "(allow file-read* (subpath " + q(cwd) + "))", "(allow file-write* (subpath " + q(cwd) + "))", "(allow file-read* (subpath \"/tmp\"))", "(allow file-write* (subpath \"/tmp\"))", "(deny file-read* (subpath " + q(home+"/.ssh") + ") (subpath " + q(home+"/.aws") + ") (subpath " + q(home+"/.config") + ") (subpath " + q(home+"/.kube") + ") (subpath " + q(home+"/.azure") + "))"}, "\n")
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", profile, args[0])
	cmd.Args = append(cmd.Args, args[1:]...)
	cmd.Env = sandboxEnvironment()
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
func sandboxChild(args []string) error { return fmt.Errorf("internal sandbox child is Linux-only") }
