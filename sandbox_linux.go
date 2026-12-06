//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	landlockCreateRuleset        = 444
	landlockAddRule              = 445
	landlockRestrictSelf         = 446
	landlockRulePathBeneath      = 1
	landlockCreateRulesetVersion = 1
	landlockAccessExecute        = uint64(1 << 0)
	landlockAccessWriteFile      = uint64(1 << 1)
	landlockAccessReadFile       = uint64(1 << 2)
	landlockAccessReadDir        = uint64(1 << 3)
	landlockAccessRemoveDir      = uint64(1 << 4)
	landlockAccessRemoveFile     = uint64(1 << 5)
	landlockAccessMakeChar       = uint64(1 << 6)
	landlockAccessMakeDir        = uint64(1 << 7)
	landlockAccessMakeReg        = uint64(1 << 8)
	landlockAccessMakeSock       = uint64(1 << 9)
	landlockAccessMakeFIFO       = uint64(1 << 10)
	landlockAccessMakeBlock      = uint64(1 << 11)
	landlockAccessMakeSym        = uint64(1 << 12)
	landlockAccessRefer          = uint64(1 << 13)
	landlockAccessTruncate       = uint64(1 << 14)
	linuxOPath                   = 0x200000
	prSetNoNewPrivs              = 38
	prSetSeccomp                 = 22
	seccompModeFilter            = 2
)

type landlockRulesetAttr struct{ HandledAccessFS uint64 }
type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
	Padding       uint32
}

func sandboxRun(args []string, oauth bool) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: seatbelt run -- <command> [args...]")
	}
	if err := authorizeRun(args); err != nil {
		return err
	}
	broker, err := startNetworkBroker()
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
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	token, err := newSandboxInternalToken()
	if err != nil {
		return err
	}
	resolved, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	args = append([]string{resolved}, args[1:]...)
	sessionHome := ""
	if oauth {
		sessionHome, err = os.MkdirTemp("", "seatbelt-home-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(sessionHome)
		if err = copyOAuthConfig(home, sessionHome); err != nil {
			return fmt.Errorf("prepare temporary OAuth configuration: %w", err)
		}
	}
	socketInSandbox := "/tmp/seatbelt-proxy/proxy.sock"
	wrapped := []string{"--die-with-parent", "--new-session", "--unshare-net", "--unshare-pid", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/run"}
	if oauth {
		wrapped = append(wrapped, "--bind", sessionHome, home)
	} else {
		wrapped = append(wrapped, "--tmpfs", home)
	}
	wrapped = append(wrapped, "--tmpfs", "/tmp", "--dir", "/tmp/seatbelt-proxy", "--bind", broker.path, socketInSandbox)
	mounted := map[string]bool{}
	for _, dir := range sandboxExecutableDirs(args[0]) {
		if rel, e := filepath.Rel(home, dir); e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			wrapped = appendHomeReadOnlyMount(wrapped, home, dir, mounted)
		}
	}
	wrapped = append(wrapped, "--bind", cwd, cwd)
	if gitDir := filepath.Join(cwd, ".git"); func() bool { info, e := os.Stat(gitDir); return e == nil && info.IsDir() }() {
		wrapped = append(wrapped, "--ro-bind", gitDir, gitDir)
	}
	secretFiles, secretDirs, err := deniedProjectPaths(cwd, activePolicy.ReadDeny)
	if err != nil {
		return err
	}
	for _, dir := range secretDirs {
		wrapped = append(wrapped, "--tmpfs", dir)
	}
	for _, file := range secretFiles {
		wrapped = append(wrapped, "--ro-bind", "/dev/null", file)
	}
	wrapped = append(wrapped, "--chdir", cwd, "--", exe, "__sandbox-proxy-child", socketInSandbox, token, "--")
	wrapped = append(wrapped, args...)
	cmd := exec.Command("bwrap", wrapped...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = setEnvironment(sandboxOnlineEnvironment(), sandboxInternalTokenEnv, token)
	return cmd.Run()
}

func appendHomeReadOnlyMount(options []string, home, path string, mounted map[string]bool) []string {
	path, err := filepath.Abs(path)
	if err != nil || mounted[path] {
		return options
	}
	relative, err := filepath.Rel(home, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return options
	}
	parts := strings.Split(filepath.Clean(relative), string(filepath.Separator))
	current := home
	for _, part := range parts[:len(parts)-1] {
		current = filepath.Join(current, part)
		if !mounted[current] {
			options = append(options, "--dir", current)
			mounted[current] = true
		}
	}
	options = append(options, "--dir", path, "--ro-bind", path, path)
	mounted[path] = true
	return options
}

type seccompFilter struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}
type seccompProgram struct {
	Len     uint16
	Padding [6]byte
	Filter  *seccompFilter
}

func applyNetworkSeccomp() error {
	filters := []seccompFilter{{Code: 0x20, K: 0}, {Code: 0x15, Jt: 0, Jf: 1, K: uint32(syscall.SYS_SOCKET)}, {Code: 0x06, K: 0x00050000 | uint32(syscall.EPERM)}, {Code: 0x15, Jt: 0, Jf: 1, K: uint32(syscall.SYS_SOCKETPAIR)}, {Code: 0x06, K: 0x00050000 | uint32(syscall.EPERM)}, {Code: 0x06, K: 0x7fff0000}}
	program := seccompProgram{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetSeccomp, seccompModeFilter, uintptr(unsafe.Pointer(&program)))
	if errno != 0 {
		return errno
	}
	return nil
}

func landlockAvailable() bool {
	abi, _, errno := syscall.RawSyscall(landlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	return errno == 0 && abi >= 1
}
func sandboxRunBubblewrap(args []string) error {
	bubblewrap, err := exec.LookPath("bwrap")
	if err != nil {
		return fmt.Errorf("Landlock is unavailable and bubblewrap is not installed")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	wrapped := []string{"--die-with-parent", "--new-session", "--unshare-net", "--ro-bind", "/", "/", "--tmpfs", home, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", cwd, cwd, "--chdir", cwd, "--"}
	wrapped = append(wrapped, args...)
	cmd := exec.Command(bubblewrap, wrapped...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = sandboxEnvironment()
	return cmd.Run()
}

func sandboxChild(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing command")
	}
	if err := applyLandlock(); err != nil {
		return fmt.Errorf("Linux Landlock sandbox unavailable: %w", err)
	}
	if err := applyNetworkSeccomp(); err != nil {
		return fmt.Errorf("offline network filter unavailable: %w", err)
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, args, sandboxEnvironment())
}
func applyLandlock() error {
	abi, _, errno := syscall.RawSyscall(landlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return errno
	}
	if abi < 1 {
		return fmt.Errorf("kernel does not support Landlock")
	}
	handled := landlockAccessExecute | landlockAccessWriteFile | landlockAccessReadFile | landlockAccessReadDir | landlockAccessRemoveDir | landlockAccessRemoveFile | landlockAccessMakeChar | landlockAccessMakeDir | landlockAccessMakeReg | landlockAccessMakeSock | landlockAccessMakeFIFO | landlockAccessMakeBlock | landlockAccessMakeSym
	if abi >= 2 {
		handled |= landlockAccessRefer
	}
	if abi >= 3 {
		handled |= landlockAccessTruncate
	}
	attr := landlockRulesetAttr{HandledAccessFS: handled}
	fd, _, errno := syscall.RawSyscall(landlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return errno
	}
	defer syscall.Close(int(fd))
	if _, _, errno = syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); errno != 0 {
		return errno
	}
	readOnly := landlockAccessExecute | landlockAccessReadFile | landlockAccessReadDir
	for _, path := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev"} {
		if err := landlockAddPathRule(int(fd), path, readOnly&handled); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	if err = landlockAddPathRule(int(fd), cwd, handled); err != nil {
		return err
	}
	if err = landlockAddPathRule(int(fd), "/dev/null", landlockAccessReadFile|landlockAccessWriteFile); err != nil && !os.IsNotExist(err) {
		return err
	}
	_, _, errno = syscall.RawSyscall(landlockRestrictSelf, fd, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
func landlockAddPathRule(ruleset int, path string, access uint64) error {
	fd, err := syscall.Open(path, linuxOPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	rule := landlockPathBeneathAttr{AllowedAccess: access, ParentFD: int32(fd)}
	_, _, errno := syscall.RawSyscall(landlockAddRule, uintptr(ruleset), landlockRulePathBeneath, uintptr(unsafe.Pointer(&rule)))
	if errno != 0 {
		return errno
	}
	return nil
}
