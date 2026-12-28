// Package system is the host scanner's only access to the machine: reading files and
// running a fixed set of read-only commands. Tests replace both.
package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/imagefs"
)

const (
	commandTimeout = 20 * time.Second
	maxOutput      = 16 << 20
	maxFile        = 64 << 20
)

// Env is the machine being inspected.
type Env struct {
	GOOS   string
	GOARCH string
	// Root is prefixed to every path that is read. It is empty on a real host.
	Root string
	// Image, when set, is the file system of a container image or an unpacked root
	// directory: every read comes from it, links stay inside it and nothing runs.
	Image *imagefs.FS
	Home  string
	// Path is the executable search path, without relative entries.
	Path []string
	// Exec runs a program. Replace it in tests.
	Exec func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Local is the host lafke runs on.
func Local() Env {
	home, _ := os.UserHomeDir()
	var path []string
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		// A relative entry would run whatever sits in the current directory.
		if filepath.IsAbs(p) {
			path = append(path, filepath.Clean(p))
		}
	}
	return Env{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Home: home, Path: path, Exec: run}
}

// ErrNotFound reports a program that is not installed.
var ErrNotFound = exec.ErrNotFound

// passed are the only variables a probed program inherits, so no token in the
// environment reaches it. The rest keep version probes from going online, installing
// a toolchain or sending telemetry.
var passed = []string{
	"PATH", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SystemRoot", "SystemDrive", "ComSpec", "PATHEXT",
	"PSModulePath", "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "TMPDIR", "TEMP", "TMP",
	"JAVA_HOME", "RUSTUP_HOME", "CARGO_HOME", "MISE_DATA_DIR", "PYENV_ROOT", "NVM_DIR", "DOTNET_ROOT",
}

var quiet = []string{
	"LC_ALL=C", "LANG=C",
	"GOTOOLCHAIN=local", "GOFLAGS=", "GOTELEMETRY=off",
	"RUSTUP_AUTO_INSTALL=0",
	"COREPACK_ENABLE_NETWORK=0", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0", "COREPACK_ENABLE_AUTO_PIN=0",
	"npm_config_update_notifier=false", "npm_config_manage_package_manager_versions=false", "NO_UPDATE_NOTIFIER=1",
	"npm_config_offline=true", "YARN_ENABLE_TELEMETRY=0", "YARN_IGNORE_PATH=1",
	"DENO_NO_UPDATE_CHECK=1",
	"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_NOLOGO=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1",
	"HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1",
	"MISE_OFFLINE=1", "CHECKPOINT_DISABLE=1",
}

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(name), ErrNotFound)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	// A neutral directory, so no project file in the current one changes the answer.
	cmd.Dir = filepath.VolumeName(path) + string(filepath.Separator)
	for _, k := range passed {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	cmd.Env = append(cmd.Env, quiet...)
	cmd.WaitDelay = time.Second
	out := &limited{max: maxOutput}
	cmd.Stdout = out
	// Some tools print their version on stderr.
	errOut := &limited{max: maxOutput}
	cmd.Stderr = errOut
	err = cmd.Run()
	if out.over {
		return nil, fmt.Errorf("%s: output too large", filepath.Base(name))
	}
	raw := out.buf.Bytes()
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = errOut.buf.Bytes()
	}
	if err != nil {
		return raw, fmt.Errorf("%s: %w", filepath.Base(name), err)
	}
	return raw, nil
}

type limited struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		l.over = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

// Run runs a program on the inspected host.
func (e Env) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.Exec == nil {
		return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	return e.Exec(ctx, name, args...)
}

// PowerShell runs a script with Windows PowerShell, loading the named modules from the
// directory Windows ships them in. Module auto-loading would otherwise read every module
// on PSModulePath the first time a command is missing, which takes longer than a
// command may run on a machine with many of them, and could run a module another
// program or user put there.
func (e Env) PowerShell(ctx context.Context, script string, modules ...string) ([]byte, error) {
	// A warning is written among the output, where it breaks the JSON a script prints.
	setup := "$WarningPreference='SilentlyContinue'\n$env:PSModulePath=\"$PSHOME\\Modules\"\n"
	for _, m := range modules {
		setup += "Import-Module \"$PSHOME\\Modules\\" + m + "\" -ErrorAction SilentlyContinue\n"
	}
	return e.Run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", setup+script)
}

// Real maps a path on the inspected host to the path to open.
func (e Env) Real(path string) string {
	if e.Root == "" {
		return path
	}
	return filepath.Join(e.Root, path)
}

// ReadFile reads a regular file of bounded size.
func (e Env) ReadFile(path string) ([]byte, error) {
	f, err := e.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s: is a directory", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFile {
		return nil, fmt.Errorf("%s: file too large", path)
	}
	return raw, nil
}

// Open opens a file of the inspected system.
func (e Env) Open(name string) (fs.File, error) {
	// Opening a pipe or a device that stands where a file is expected would block or
	// read without end.
	if info, err := e.Stat(name); err != nil {
		return nil, err
	} else if info.Mode()&(fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice) != 0 {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	if e.Image != nil {
		return e.Image.Open(imagePath(name))
	}
	return os.Open(e.Real(name))
}

// imagePath turns an absolute path inside an image into a name in its file system.
func imagePath(name string) string {
	if p := strings.TrimPrefix(path.Clean("/"+filepath.ToSlash(name)), "/"); p != "" {
		return p
	}
	return "."
}

func (e Env) ReadDir(name string) ([]fs.DirEntry, error) {
	if e.Image != nil {
		return e.Image.ReadDir(imagePath(name))
	}
	return os.ReadDir(e.Real(name))
}

func (e Env) Stat(name string) (fs.FileInfo, error) {
	if e.Image != nil {
		return e.Image.Stat(imagePath(name))
	}
	return os.Stat(e.Real(name))
}

// Exists reports whether a path is present.
func (e Env) Exists(path string) bool {
	_, err := e.Stat(path)
	return err == nil
}

// Glob is filepath.Glob on the inspected host, returning host paths.
func (e Env) Glob(pattern string) []string {
	if e.Image != nil {
		matches, err := fs.Glob(*e.Image, imagePath(pattern))
		if err != nil {
			return nil
		}
		for i, m := range matches {
			matches[i] = "/" + m
		}
		return matches
	}
	matches, err := filepath.Glob(e.Real(pattern))
	if err != nil {
		return nil
	}
	if e.Root == "" {
		return matches
	}
	for i, m := range matches {
		matches[i] = strings.TrimPrefix(m, filepath.Clean(e.Root))
	}
	return matches
}

// Resolve follows symlinks and returns a host path, or the path itself.
func (e Env) Resolve(path string) string {
	if e.Image != nil {
		if real, err := e.Image.Resolve(imagePath(path)); err == nil {
			return "/" + real
		}
		return path
	}
	real, err := filepath.EvalSymlinks(e.Real(path))
	if err != nil {
		return path
	}
	if e.Root == "" {
		return real
	}
	root, err := filepath.EvalSymlinks(e.Root)
	if err != nil {
		return path
	}
	if rest, ok := strings.CutPrefix(real, root); ok {
		return rest
	}
	return path
}

// Display hides the home directory, which usually contains the user name.
func (e Env) Display(path string) string {
	if e.Home != "" {
		if rest, ok := strings.CutPrefix(path, e.Home); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
			return "~" + rest
		}
	}
	return path
}

// Denied reports a permission error.
func Denied(err error) bool { return errors.Is(err, fs.ErrPermission) }

// ReadLink returns the target of a symbolic link without following it.
func (e Env) ReadLink(name string) (string, error) {
	if e.Image != nil {
		return e.Image.ReadLink(imagePath(name))
	}
	return os.Readlink(e.Real(name))
}
