package control

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/lafke/lafke/internal/signing"
)

// RotateAudit archives the authenticated previous epoch before starting a
// separately pinned chain. The caller must retain the archive and old pin.
func (s *Store) RotateAudit(path string, secret []byte) error {
	next, err := signing.Parse(secret)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signer == nil || len(next.Public()) == 32 || bytes.Equal(next.Public(), s.signer.Public()) {
		return fmt.Errorf("rotation requires a distinct mldsa87-p521 key")
	}
	if err := s.backup(path); err != nil {
		return err
	}
	state := s.state
	state.Tenants = make(map[string]*Tenant, len(s.state.Tenants))
	for id, tenant := range s.state.Tenants {
		old := AuditExport{1, base64.StdEncoding.EncodeToString(s.signer.Public()), tenant.Audit}
		t := *tenant
		t.Audit = nil
		event := AuditEvent{Sequence: 1, Actor: "operator:rotation", Action: "audit.rotate.sha256:" + digest(old), Time: UTC(), StateDigest: digest(t)}
		raw, err := json.Marshal(event)
		if err != nil {
			return err
		}
		sig, err := next.Sign(raw)
		if err != nil {
			return err
		}
		event.Signature = base64.StdEncoding.EncodeToString(sig)
		t.Audit = []AuditEvent{event}
		state.Tenants[id] = &t
	}
	if err := s.save(state); err != nil {
		return err
	}
	s.state = state
	s.signer = next
	return nil
}
