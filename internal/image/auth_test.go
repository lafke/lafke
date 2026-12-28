package image_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/image"
)

func dockerConfig(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dir)
}

func TestDockerCredentials(t *testing.T) {
	login := base64.StdEncoding.EncodeToString([]byte("user:pa:ss"))
	dockerConfig(t, `{"auths":{"https://index.docker.io/v1/":{"auth":"`+login+`"},"ghcr.io":{"identitytoken":"refresh"},"bad.test":{"auth":"%"}}}`)
	for registry, want := range map[string]image.Credential{
		"registry-1.docker.io": {Username: "user", Secret: "pa:ss"},
		"ghcr.io":              {Username: "<token>", Secret: "refresh"},
		"other.test":           {},
	} {
		if got, err := image.DockerCredentials(context.Background(), registry); err != nil || got != want {
			t.Errorf("%s: %+v %v", registry, got, err)
		}
	}
	if _, err := image.DockerCredentials(context.Background(), "bad.test"); err == nil {
		t.Error("accepted an unreadable login")
	}
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	if got, err := image.DockerCredentials(context.Background(), "ghcr.io"); err != nil || got.Secret != "" {
		t.Errorf("no file: %+v %v", got, err)
	}
	dockerConfig(t, `{"credsStore":"../../bin/sh"}`)
	if _, err := image.DockerCredentials(context.Background(), "ghcr.io"); err == nil {
		t.Error("ran a helper named by a path")
	}
}

func TestDockerCredentialHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper is a shell script")
	}
	bin := t.TempDir()
	script := `#!/bin/sh
read -r server
case "$server" in
ghcr.io) echo '{"ServerURL":"ghcr.io","Username":"u","Secret":"s"}' ;;
none.test) echo 'credentials not found in native keychain'; exit 1 ;;
*) echo 'leaked-secret'; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker-credential-fake"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dockerConfig(t, `{"credsStore":"fake"}`)
	if got, err := image.DockerCredentials(context.Background(), "ghcr.io"); err != nil || got != (image.Credential{Username: "u", Secret: "s"}) {
		t.Errorf("%+v %v", got, err)
	}
	if got, err := image.DockerCredentials(context.Background(), "none.test"); err != nil || got.Secret != "" {
		t.Errorf("nothing stored: %+v %v", got, err)
	}
	if _, err := image.DockerCredentials(context.Background(), "broken.test"); err == nil || strings.Contains(err.Error(), "leaked") {
		t.Errorf("failure: %v", err)
	}
}

func TestPullWithCredentials(t *testing.T) {
	b := build(t, "amd64", baseLayers(t), gzipped)
	serve := func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		body, ok := b.blobs[id]
		if id == "latest" {
			body, ok = b.manifest, true
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write(body)
	}
	for name, c := range map[string]struct {
		challenge, accepted string
		cred                image.Credential
	}{
		"basic":          {`Basic realm="registry"`, "Basic " + base64.StdEncoding.EncodeToString([]byte("u:s")), image.Credential{Username: "u", Secret: "s"}},
		"token":          {`Bearer realm="https://auth.example.test/token",service="registry"`, "Bearer private", image.Credential{Username: "u", Secret: "s"}},
		"identity token": {`Bearer realm="https://auth.example.test/token",service="registry"`, "Bearer private", image.Credential{Username: "<token>", Secret: "s"}},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				user, pass, _ := r.BasicAuth()
				refresh := r.Method == http.MethodPost && r.PostFormValue("refresh_token") == "s" && r.URL.RawQuery == ""
				if refresh || user == "u" && pass == "s" {
					w.Write([]byte(`{"token":"private"}`))
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Authorization") != c.accepted {
				w.Header().Set("Www-Authenticate", c.challenge)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			serve(w, r)
		}))
		var asked []string
		registry := image.Registry{Client: &http.Client{Transport: rewrite{server}}}
		if _, err := registry.Pull(context.Background(), "registry.example.test/team/demo", ""); err == nil {
			t.Errorf("%s: pulled without credentials", name)
		}
		registry.Credentials = func(_ context.Context, host string) (image.Credential, error) {
			asked = append(asked, host)
			return c.cred, nil
		}
		img, err := registry.Pull(context.Background(), "registry.example.test/team/demo", "")
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else {
			img.Close()
		}
		if len(asked) == 0 || asked[0] != "registry.example.test" {
			t.Errorf("%s: asked for %v", name, asked)
		}
		server.Close()
	}
}
