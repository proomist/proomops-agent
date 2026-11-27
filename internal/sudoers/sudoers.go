// Package sudoers, Proomops Agent'ın ayrıcalıksız sistem kullanıcısı için
// yalnızca actions.yaml içindeki izinli aksiyonları kapsayan kısıtlı sudoers
// kuralları üretir (M4-AJN-14).
package sudoers

import (
	"fmt"
	"strings"

	"github.com/proomist/proomops-agent/internal/config"
)

// Generate, actions içindeki requires_sudo=true aksiyonlar için NOPASSWD kuralları üretir.
// Hiçbir zaman NOPASSWD: ALL üretmez.
func Generate(user string, actions *config.ActionSet) string {
	if user == "" {
		user = "proomops-agent"
	}
	var b strings.Builder
	b.WriteString("# Proomops Agent tarafından üretilmiştir — elle düzenlemeyin.\n")
	b.WriteString("Defaults:" + user + " !requiretty\n")

	if actions == nil {
		return b.String()
	}

	seen := make(map[string]struct{})
	for _, a := range actions.Ordered {
		if !a.RequiresSudo || len(a.Argv) == 0 {
			continue
		}
		parts := make([]string, 0, len(a.Argv))
		for i, arg := range a.Argv {
			if i > 0 && strings.Contains(arg, "{{") {
				parts = append(parts, "*")
			} else {
				parts = append(parts, arg)
			}
		}
		cmdSpec := strings.Join(parts, " ")
		if _, dup := seen[cmdSpec]; dup {
			continue
		}
		seen[cmdSpec] = struct{}{}
		_, _ = fmt.Fprintf(&b, "%s ALL=(root) NOPASSWD: %s\n", user, cmdSpec)
	}
	return b.String()
}
