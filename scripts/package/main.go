// Command package builds a CLI archive for a release target.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: package goos goarch version")
	}
	platform, arch, version := args[0], args[1], args[2]
	root, err := filepath.Abs(os.Getenv("CLI_DIR"))
	if err != nil {
		return err
	}
	dir := os.Getenv("OUT_DIR")
	if dir == "" {
		dir = "dist"
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp("", "lafke-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	git := func(fallback string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		b, e := cmd.Output()
		if e != nil {
			return fallback
		}
		return strings.TrimSpace(string(b))
	}
	ld := "-s -w -X main.version=" + version + " -X main.commit=" + git("none", "rev-parse", "--short", "HEAD") + " -X main.date=" + git("unknown", "log", "-1", "--format=%cI")
	binary, ext := "lafke", ".tar.gz"
	if platform == "windows" {
		binary += ".exe"
		ext = ".zip"
	}
	path := filepath.Join(stage, binary)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ld, "-o", path, "./cmd/lafke")
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0", "GOOS="+platform, "GOARCH="+arch)
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		return err
	}
	dest := filepath.Join(dir, "lafke_"+platform+"_"+arch+ext)
	f, err := os.CreateTemp(dir, ".package-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = pack(f, platform == "windows", path, filepath.Join(root, "LICENSE"))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), dest); err != nil {
		return err
	}
	fmt.Println(dest)
	return nil
}
func pack(out io.Writer, windows bool, paths ...string) error {
	var z *zip.Writer
	var t *tar.Writer
	var gz *gzip.Writer
	if windows {
		z = zip.NewWriter(out)
	} else {
		gz = gzip.NewWriter(out)
		t = tar.NewWriter(gz)
	}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		var w io.Writer
		if windows {
			h, e := zip.FileInfoHeader(info)
			if e != nil {
				return e
			}
			h.Method = zip.Deflate
			w, err = z.CreateHeader(h)
		} else {
			h, e := tar.FileInfoHeader(info, "")
			if e != nil {
				return e
			}
			err = t.WriteHeader(h)
			w = t
		}
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, f)
		f.Close()
		if err != nil {
			return err
		}
	}
	if windows {
		return z.Close()
	}
	if err := t.Close(); err != nil {
		return err
	}
	return gz.Close()
}
