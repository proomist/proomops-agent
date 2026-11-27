package sudoers

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/proomist/proomops-agent/internal/config"
)

func TestGenerateSudoersAndEscaping(t *testing.T) {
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
          options: ["fast", "key=val:1"]
  - id: disk.df
    argv: ["/bin/df", "-h"]
    risk: R1
    requires_sudo: false
`
	set, err := config.ParseActionsYAML([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Generate("proomops-agent", set)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "proomops-agent ALL=(root) NOPASSWD: /usr/bin/timeout -k 5 30 /usr/bin/systemctl reload *") {
		t.Fatalf("beklenen sudoers satırı yok: %s", out)
	}
	if !strings.Contains(out, `proomops-agent ALL=(root) NOPASSWD: /usr/bin/timeout -k 5 15 /usr/local/bin/switch-mode fast`) ||
		!strings.Contains(out, `proomops-agent ALL=(root) NOPASSWD: /usr/bin/timeout -k 5 15 /usr/local/bin/switch-mode key\=val\:1`) {
		t.Fatalf("enumerated seçenekleri/kaçış hatalı: %s", out)
	}
	if strings.Contains(out, "/bin/df") || strings.Contains(out, "NOPASSWD: ALL") {
		t.Fatalf("istenmeyen kural üretildi: %s", out)
	}

	if _, err := Generate("bad user!", set); err == nil {
		t.Fatal("geçersiz kullanıcı adı kabul edildi")
	}

	// visudo sistemde mevcutsa gerçek sözdizimi doğrulaması yap
	if _, err := exec.LookPath("visudo"); err == nil {
		if err := ValidateWithVisudo(context.Background(), out); err != nil {
			t.Fatalf("visudo doğrulaması başarısız: %v", err)
		}
	}
}
