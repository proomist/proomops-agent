package config

import (
	"testing"

	"github.com/proomist/proomops-agent/protocol"
)

const sampleActionsYAML = `
version: 1
actions:
  - id: nginx.reload
    name: Nginx Reload
    summary: Reloads nginx configuration
    command_template: "systemctl reload {{service}}"
    argv: ["/usr/bin/systemctl", "reload", "{{service}}"]
    risk: R2
    requires_sudo: true
    allow_watch: true
    timeout_seconds: 30
    parameters:
      - key: service
        label: Service
        rule:
          type: systemd_unit
  - id: log.tail
    name: Log Tail
    argv: ["/usr/bin/journalctl", "-n", "{{lines}}", "-u", "{{unit}}"]
    risk: R1
    allow_watch: false
    parameters:
      - key: lines
        label: Lines
        rule:
          type: integer_range
          min: 10
          max: 500
      - key: unit
        label: Unit
        rule:
          type: systemd_unit
`

func TestParseActionsYAMLValidAndDescriptors(t *testing.T) {
	set, err := ParseActionsYAML([]byte(sampleActionsYAML))
	if err != nil {
		t.Fatal(err)
	}
	a, ok := set.Lookup("nginx.reload")
	if !ok {
		t.Fatal("nginx.reload bulunamadı")
	}
	if !a.RequiresSudo || !a.AllowWatch || a.Risk != protocol.RiskR2 {
		t.Fatalf("beklenmedik alanlar: %+v", a)
	}
	descs := set.ToDescriptors()
	if len(descs) != 2 || descs[0].ActionID != "nginx.reload" {
		t.Fatalf("descriptor dönüşümü hatalı: %+v", descs)
	}
}

func TestParseActionsYAMLRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"wrong_version", "version: 2\nactions: []"},
		{"relative_argv0", "version: 1\nactions:\n  - id: a\n    argv: [systemctl]\n    risk: R1"},
		{"r0_risk", "version: 1\nactions:\n  - id: a\n    argv: [/bin/true]\n    risk: R0"},
		{"undefined_placeholder", "version: 1\nactions:\n  - id: a\n    argv: [/bin/echo, '{{x}}']\n    risk: R1"},
		{"bad_integer_range", "version: 1\nactions:\n  - id: a\n    argv: [/bin/echo, '{{n}}']\n    risk: R1\n    parameters:\n      - key: n\n        label: N\n        rule:\n          type: integer_range\n          min: 10\n          max: 5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseActionsYAML([]byte(tc.yaml)); err == nil {
				t.Fatalf("%s kabul edildi", tc.name)
			}
		})
	}
}
