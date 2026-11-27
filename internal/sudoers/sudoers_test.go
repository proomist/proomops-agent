package sudoers

import (
	"strings"
	"testing"

	"github.com/proomist/proomops-agent/internal/config"
)

func TestGenerateSudoers(t *testing.T) {
	const y = `
version: 1
actions:
  - id: nginx.reload
    argv: ["/usr/bin/systemctl", "reload", "{{service}}"]
    risk: R2
    requires_sudo: true
    timeout_seconds: 30
    parameters:
      - key: service
        label: Service
        rule:
          type: systemd_unit
  - id: mode.switch
    argv: ["/usr/local/bin/switch-mode", "{{mode}}"]
    risk: R2
    requires_sudo: true
    timeout_seconds: 15
    parameters:
      - key: mode
        label: Mode
        rule:
          type: enumerated
          options: ["fast", "safe"]
  - id: disk.df
    argv: ["/bin/df", "-h"]
    risk: R1
    requires_sudo: false
`
	set, err := config.ParseActionsYAML([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	out := Generate("proomops-agent", set)
	if !strings.Contains(out, "proomops-agent ALL=(root) NOPASSWD: /usr/bin/timeout -k 5 30 /usr/bin/systemctl reload *") {
		t.Fatalf("beklenen sudoers satırı yok: %s", out)
	}
	if !strings.Contains(out, "proomops-agent ALL=(root) NOPASSWD: /usr/bin/timeout -k 5 15 /usr/local/bin/switch-mode fast") ||
		!strings.Contains(out, "proomops-agent ALL=(root) NOPASSWD: /usr/bin/timeout -k 5 15 /usr/local/bin/switch-mode safe") {
		t.Fatalf("enumerated seçenekleri açılmadı: %s", out)
	}
	if strings.Contains(out, "switch-mode *") {
		t.Fatalf("enumerated için gereksiz joker kullanıldı: %s", out)
	}
	if strings.Contains(out, "/bin/df") || strings.Contains(out, "NOPASSWD: ALL") {
		t.Fatalf("istenmeyen kural üretildi: %s", out)
	}
}
