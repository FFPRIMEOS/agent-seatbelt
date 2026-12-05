package main

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const snapshotLimit = 100 << 20

func snapshotDir() (string, error) {
	h, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(h, ".local", "share", "seatbelt", "snapshots"), nil
}
func shouldSnapshot(command string) bool {
	c := strings.ToLower(command)
	for _, needle := range []string{"npm install", "pip install", "go install", "cargo install", "rm ", "mv ", "cp ", "tee ", " >", "sed -i", "git checkout", "git restore", "git clean", "git reset", "terraform apply", "terraform destroy"} {
		if strings.Contains(c, needle) {
			return true
		}
	}
	return false
}
func createSnapshot(root string) (string, error) {
	root, e := filepath.Abs(root)
	if e != nil {
		return "", e
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	home, _ = filepath.Abs(home)
	if root == home || root == string(filepath.Separator) {
		return "", fmt.Errorf("refusing to snapshot home or filesystem root")
	}
	dir, e := snapshotDir()
	if e != nil {
		return "", e
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	path := filepath.Join(dir, time.Now().UTC().Format("20060102T150405.000000000Z")+".zip")
	f, e := os.Create(path)
	if e != nil {
		return "", e
	}
	zw := zip.NewWriter(f)
	total := int64(0)
	skip := map[string]bool{".git": true, "node_modules": true, "vendor": true, ".toolchain": true, ".local": true}
	e = filepath.Walk(root, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		for _, part := range parts {
			if skip[part] {
				if info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		total += info.Size()
		if total > snapshotLimit {
			return fmt.Errorf("project snapshot exceeds %d MiB", snapshotLimit>>20)
		}
		h, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(rel)
		h.Method = zip.Deflate
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(w, src)
		closeErr := src.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	closeZip := zw.Close()
	closeFile := f.Close()
	if e != nil {
		_ = os.Remove(path)
		return "", e
	}
	if closeZip != nil {
		_ = os.Remove(path)
		return "", closeZip
	}
	if closeFile != nil {
		_ = os.Remove(path)
		return "", closeFile
	}
	return path, nil
}
func restoreLatest(root string) error {
	dir, e := snapshotDir()
	if e != nil {
		return e
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	var names []string
	for _, x := range entries {
		if !x.IsDir() && strings.HasSuffix(x.Name(), ".zip") {
			names = append(names, x.Name())
		}
	}
	if len(names) == 0 {
		return fmt.Errorf("no snapshots found")
	}
	sort.Strings(names)
	root, e = filepath.Abs(root)
	if e != nil {
		return e
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	home, _ = filepath.Abs(home)
	if root == home || root == string(filepath.Separator) {
		return fmt.Errorf("refusing to restore home or filesystem root")
	}
	zr, e := zip.OpenReader(filepath.Join(dir, names[len(names)-1]))
	if e != nil {
		return e
	}
	defer zr.Close()
	for _, z := range zr.File {
		dest := filepath.Join(root, filepath.FromSlash(z.Name))
		rel, err := filepath.Rel(root, dest)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe snapshot path")
		}
		if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return err
		}
		src, err := z.Open()
		if err != nil {
			return err
		}
		mode := z.Mode().Perm()
		if mode == 0 {
			mode = 0600
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			src.Close()
			return err
		}
		_, copyErr := io.Copy(out, src)
		closeIn := src.Close()
		closeOut := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeIn != nil {
			return closeIn
		}
		if closeOut != nil {
			return closeOut
		}
	}
	return nil
}
