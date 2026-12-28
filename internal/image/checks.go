package image

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/imagefs"
)

// SecretScanner looks for credentials in several files at once; the result matches
// the input order. It is the analysis engine's secret detection.
type SecretScanner func(names []string, contents [][]byte) [][]finding.Finding

const (
	maxSecretFile  = 1 << 20
	maxSecretBytes = 512 << 20
	secretBatch    = 16 << 20
)

type candidate struct {
	name string
	// layer is the layer that wrote a file the final image no longer shows, or -1.
	layer int
	body  func() ([]byte, error)
}

// secrets scans text files of the final file system and, for an image, the versions
// earlier layers ship although a later one removed or replaced them. The two are
// reported apart: only the first is visible to the running container, but anyone
// with the image can read both.
func secrets(ctx context.Context, scan SecretScanner, fsys imagefs.FS, owned map[string]bool, tree *imagefs.Tree) ([]finding.Finding, []finding.Check) {
	if scan == nil {
		return nil, []finding.Check{{Name: "secrets", Status: inventory.StatusUnchecked, Detail: "file contents were not searched for secrets: that needs the lafke engine"}}
	}
	var candidates []candidate
	_ = fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || owned[name] {
			return nil
		}
		if top, _, _ := strings.Cut(name, "/"); top == "proc" || top == "sys" || top == "dev" {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Size() > 0 && info.Size() <= maxSecretFile {
			candidates = append(candidates, candidate{name, -1, func() ([]byte, error) { return fs.ReadFile(fsys, name) }})
		}
		return nil
	})
	if tree != nil {
		for _, v := range tree.Removed() {
			content := tree.Content(v)
			if content.Size() > 0 && content.Size() <= maxSecretFile && !owned[v.Path] {
				candidates = append(candidates, candidate{v.Path, v.Layer, func() ([]byte, error) { return io.ReadAll(content) }})
			}
		}
	}

	var found []finding.Finding
	var checks []finding.Check
	var batch []candidate
	var names []string
	var contents [][]byte
	size, total := 0, 0
	// Files the engine could not search in full are one check, not a finding each.
	var partial []string
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for i, results := range scan(names, contents) {
			for _, f := range results {
				if strings.HasPrefix(f.ID, "sast:secrets-unchecked") {
					partial = append(partial, batch[i].name)
					continue
				}
				if c := batch[i]; c.layer >= 0 {
					f.ID += ":removed-layer"
					f.Detail = strings.TrimSpace(fmt.Sprintf("in layer %d and removed or replaced later; the image still ships it. %s", c.layer, f.Detail))
				}
				found = append(found, f)
			}
		}
		batch, names, contents, size = nil, nil, nil, 0
	}
	for _, c := range candidates {
		if ctx.Err() != nil {
			break
		}
		if total >= maxSecretBytes {
			checks = append(checks, finding.Check{Name: "secrets", Status: inventory.StatusUnchecked, Detail: "the secret search stopped at its size limit"})
			break
		}
		body, err := c.body()
		if err != nil {
			checks = append(checks, finding.Check{Name: "secrets", Status: inventory.StatusFailed, Detail: "cannot read " + c.name})
			continue
		}
		// Binary files are not searched.
		if bytes.IndexByte(body[:min(len(body), 8000)], 0) >= 0 {
			continue
		}
		batch, names, contents = append(batch, c), append(names, c.name), append(contents, body)
		size, total = size+len(body), total+len(body)
		if size >= secretBatch {
			flush()
		}
	}
	flush()
	if len(partial) > 0 {
		slices.Sort(partial)
		partial = slices.Compact(partial)
		checks = append(checks, finding.Check{Name: "secrets", Status: inventory.StatusUnchecked, Detail: fmt.Sprintf(
			"%d file(s) were too large or had lines too long to search in full, such as %s",
			len(partial), strings.Join(partial[:min(len(partial), 5)], ", "))})
	}
	return found, checks
}

var secretName = regexp.MustCompile(`(?i)(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)S?$`)

// configuration reports settings of the image itself.
func configuration(img *Image) []finding.Finding {
	var out []finding.Finding
	add := func(id string, severity finding.Severity, title, subject, detail, remediation string) {
		out = append(out, finding.Finding{ID: "container:" + id, Severity: severity, Title: title, Subject: subject, Detail: detail, Remediation: remediation})
	}
	c := img.Config.Config
	user, _, _ := strings.Cut(c.User, ":")
	if user == "" || user == "root" || user == "0" {
		add("root-user", finding.SeverityMedium, "Containers run as root by default", "image:config:user",
			"the image sets no unprivileged USER; a runtime setting can still override it", "Set USER to an unprivileged account.")
	}
	for _, e := range c.Env {
		name, value, _ := strings.Cut(e, "=")
		// The name and an empty value or a file reference are not a secret.
		if secretName.MatchString(name) && value != "" && !strings.HasPrefix(value, "/") {
			// The value is never reported.
			add("env-secret", finding.SeverityHigh, "An environment variable looks like it holds a credential", "image:config:env:"+name,
				"anyone with the image can read it", "Pass the credential at run time and rotate it.")
		}
	}
	if _, ok := c.ExposedPorts["22/tcp"]; ok {
		add("ssh-port", finding.SeverityLow, "The image exposes an SSH port", "image:config:port:22",
			"EXPOSE documents a port; it does not publish it", "Use the runtime's exec instead of SSH in containers.")
	}
	for i, h := range img.Config.History {
		if m := historySecret.FindStringSubmatch(h.CreatedBy); m != nil {
			add("history-secret", finding.SeverityHigh, "The build history records what looks like a credential", fmt.Sprintf("image:history:%d:%s", i, m[1]),
				"build arguments and commands are stored in the image", "Use build secrets and rotate the credential.")
		}
	}
	return out
}

var historySecret = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY))=['"]?[^\s'"$/]{6,}`)

// permissions reports accounts and files that give away privilege.
func permissions(fsys imagefs.FS) []finding.Finding {
	var out []finding.Finding
	if raw, err := fs.ReadFile(fsys, "etc/shadow"); err == nil {
		for line := range strings.Lines(string(raw)) {
			fields := strings.Split(line, ":")
			if len(fields) > 1 && fields[1] == "" {
				out = append(out, finding.Finding{ID: "container:empty-password", Severity: finding.SeverityHigh, Title: "An account has no password",
					Subject: "image:account:" + fields[0], Remediation: "Lock the account or set a password."})
			}
		}
	}
	var setuid, writable []string
	_ = fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		mode := info.Mode()
		switch {
		case mode.IsRegular() && mode&(fs.ModeSetuid|fs.ModeSetgid) != 0:
			setuid = append(setuid, "/"+name)
		case mode&0o002 != 0 && (mode.IsRegular() || mode.IsDir() && mode&fs.ModeSticky == 0):
			writable = append(writable, "/"+name)
		}
		return nil
	})
	list := func(names []string) string {
		slices.Sort(names)
		s := strings.Join(names[:min(len(names), 10)], ", ")
		if len(names) > 10 {
			s += fmt.Sprintf(" and %d more", len(names)-10)
		}
		return s
	}
	if len(setuid) > 0 {
		out = append(out, finding.Finding{ID: "container:setuid-files", Severity: finding.SeverityInfo, Title: "Programs run with their owner's privileges",
			Subject: "image:files:setuid", Detail: list(setuid), Remediation: "Remove the bit from programs the container does not need."})
	}
	if len(writable) > 0 {
		out = append(out, finding.Finding{ID: "container:world-writable", Severity: finding.SeverityLow, Title: "Files or directories are writable by any user",
			Subject: "image:files:world-writable", Detail: list(writable), Remediation: "Restrict the permissions."})
	}
	return out
}
