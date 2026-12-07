package opsd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// FileConfig is the deployment-owned opsd configuration. Secrets are read
// from a file, never embedded in JSON.
type FileConfig struct {
	InstanceID      string       `json:"instance_id"`
	LedgerDir       string       `json:"ledger_dir"`
	SecretFile      string       `json:"secret_file"`
	ControlSocket   string       `json:"control_socket"`
	JobSocketDir    string       `json:"job_socket_dir"`
	HistoryDir      string       `json:"history_dir"`
	DomainCgroup    string       `json:"domain_cgroup"`
	OpsIssuedMarker string       `json:"ops_issued_marker"`
	SystemdPath     string       `json:"systemd_path,omitempty"`
	ScriptRoot      string       `json:"script_root,omitempty"`
	ScriptSpecs     []ScriptSpec `json:"scripts,omitempty"`
}

// LoadFileConfig strictly decodes an opsd config, including nested duplicate
// keys and unknown fields, then reads the secret with owner-only permissions.
func LoadFileConfig(path string) (FileConfig, error) {
	var cfg FileConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := strictDecode(b, &cfg); err != nil {
		return cfg, err
	}
	for name, value := range map[string]string{
		"instance_id": cfg.InstanceID, "ledger_dir": cfg.LedgerDir,
		"secret_file": cfg.SecretFile, "control_socket": cfg.ControlSocket,
		"job_socket_dir": cfg.JobSocketDir, "history_dir": cfg.HistoryDir,
		"domain_cgroup": cfg.DomainCgroup, "ops_issued_marker": cfg.OpsIssuedMarker,
	} {
		if value == "" || !filepath.IsAbs(value) && name != "instance_id" {
			return cfg, fmt.Errorf("%s must be non-empty and absolute", name)
		}
	}
	if !safeID(cfg.InstanceID) {
		return cfg, fmt.Errorf("invalid instance_id")
	}
	for name, value := range map[string]string{"systemd_path": cfg.SystemdPath, "script_root": cfg.ScriptRoot} {
		if value != "" && !filepath.IsAbs(value) {
			return cfg, fmt.Errorf("%s must be absolute", name)
		}
	}
	info, err := os.Stat(cfg.SecretFile)
	if err != nil {
		return cfg, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return cfg, fmt.Errorf("secret file must be regular and owner-only")
	}
	secret, err := os.ReadFile(cfg.SecretFile)
	if err != nil {
		return cfg, err
	}
	secret = bytes.TrimSpace(secret)
	if len(secret) < 32 {
		return cfg, fmt.Errorf("secret file must contain at least 32 bytes")
	}
	return cfg, nil
}

// Secret reads the configured secret after LoadFileConfig validated the file.
func (c FileConfig) Secret() ([]byte, error) {
	b, err := os.ReadFile(c.SecretFile)
	return bytes.TrimSpace(b), err
}

func strictDecode(b []byte, target any) error {
	if err := rejectDuplicateKeys(b); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func rejectDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var consume func() error
	consume = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return fmt.Errorf("duplicate or invalid key %q", name)
				}
				seen[name] = true
				if err := consume(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := consume(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	return consume()
}
