package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestWritableCeilingsRefuseOpsSocketOutsideOps(t *testing.T) {
	for _, ceiling := range []string{"read-only", "workspace-write"} {
		t.Run(ceiling, func(t *testing.T) {
			env := w1EnvV2(t)
			if ceiling == "read-only" {
				// The v1 helper is the read-only shape. Its manifest and record are
				// deliberately separate from the writable fixture.
				env = piEnv(t)
			} else {
				env = w1EnvV2(t)
			}
			env[EnvOpsdSocket] = filepath.Join(dir(t), "ctl.sock")
			_, err := resolveFor(t, env)
			if err == nil || !strings.Contains(err.Error(), "do not expose an ops socket") {
				t.Fatalf("ceiling %s with ops socket = %v", ceiling, err)
			}
		})
	}
}
