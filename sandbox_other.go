//go:build !linux && !darwin

package main

import "fmt"

func sandboxRun(args []string, oauth bool) error {
	return fmt.Errorf("native process sandbox is unsupported on this operating system")
}
func sandboxChild(args []string) error {
	return fmt.Errorf("native process sandbox is unsupported on this operating system")
}
