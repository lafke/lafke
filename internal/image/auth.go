package image

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Credential is what a registry is shown. A Username of "<token>" makes Secret an
// identity token, as Docker's credential helpers report one.
type Credential struct {
	Username, Secret string
}

const (
	identityToken = "<token>"
	maxCredential = 64 << 10
)

var helperName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// DockerCredentials reads what "docker login" stored for one registry: a credential
// helper, the credential store or the configuration file itself. It changes nothing.
// A registry with nothing stored gives the zero Credential. No error names a secret.
func DockerCredentials(ctx context.Context, registry string) (Credential, error) {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Credential{}, err
		}
		dir = filepath.Join(home, ".docker")
	}
	f, err := os.Open(filepath.Join(dir, "config.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return Credential{}, nil
	}
	if err != nil {
		return Credential{}, err
	}
	defer f.Close()
	var config struct {
		Auths map[string]struct {
			Auth          string `json:"auth"`
			IdentityToken string `json:"identitytoken"`
		} `json:"auths"`
		CredsStore  string            `json:"credsStore"`
		CredHelpers map[string]string `json:"credHelpers"`
	}
	if json.NewDecoder(io.LimitReader(f, maxDocument)).Decode(&config) != nil {
		return Credential{}, errors.New("the Docker configuration is not valid JSON")
	}
	// Docker Hub is stored under the name of its first API.
	names := []string{registry}
	if registry == "registry-1.docker.io" {
		names = []string{"https://index.docker.io/v1/", "index.docker.io", "docker.io"}
	}
	helper := config.CredsStore
	for _, name := range names {
		if h := config.CredHelpers[name]; h != "" {
			helper = h
			break
		}
	}
	if helper != "" {
		c, err := credentialHelper(ctx, helper, names[0])
		if err != nil || c.Secret != "" {
			return c, err
		}
	}
	for key, entry := range config.Auths {
		host := strings.TrimPrefix(strings.TrimPrefix(key, "https://"), "http://")
		host, _, _ = strings.Cut(host, "/")
		if !slices.Contains(names, key) && !slices.Contains(names, host) {
			continue
		}
		if entry.IdentityToken != "" {
			return Credential{identityToken, entry.IdentityToken}, nil
		}
		if entry.Auth == "" {
			continue
		}
		plain, err := base64.StdEncoding.DecodeString(entry.Auth)
		user, secret, ok := strings.Cut(string(plain), ":")
		if err != nil || !ok {
			return Credential{}, errors.New("the Docker configuration holds an unreadable login for " + registry)
		}
		return Credential{user, secret}, nil
	}
	return Credential{}, nil
}

// credentialHelper runs docker-credential-<name> get, found on PATH.
func credentialHelper(ctx context.Context, name, server string) (Credential, error) {
	if !helperName.MatchString(name) {
		return Credential{}, errors.New("the Docker configuration names an unusable credential helper")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	program := "docker-credential-" + name
	cmd := exec.CommandContext(ctx, program, "get")
	cmd.Stdin = strings.NewReader(server)
	var out bytes.Buffer
	cmd.Stdout = &limited{&out, maxCredential}
	cmd.WaitDelay = time.Second
	// Its output may hold a secret, so none of it reaches an error.
	if err := cmd.Run(); err != nil {
		if strings.Contains(out.String(), "credentials not found") {
			return Credential{}, nil
		}
		return Credential{}, errors.New(program + " failed")
	}
	var got struct{ Username, Secret string }
	if json.Unmarshal(out.Bytes(), &got) != nil {
		return Credential{}, errors.New(program + " gave no readable credential")
	}
	return Credential{got.Username, got.Secret}, nil
}

// limited drops what is written past its size.
type limited struct {
	to   *bytes.Buffer
	size int
}

func (l *limited) Write(p []byte) (int, error) {
	if n := l.size - l.to.Len(); n > 0 {
		l.to.Write(p[:min(n, len(p))])
	}
	return len(p), nil
}
