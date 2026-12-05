package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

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
