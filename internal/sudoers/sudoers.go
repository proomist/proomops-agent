// Package sudoers, Proomops Agent'ın ayrıcalıksız sistem kullanıcısı için
// yalnızca actions.yaml içindeki izinli aksiyonları kapsayan kısıtlı sudoers
// kuralları üretir (M4-AJN-14).
package sudoers

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/protocol"
)

// Generate, actions içindeki requires_sudo=true aksiyonlar için en dar kapsamlı
// NOPASSWD kurallarını üretir. enumerated parametreleri '*' yerine tek tek açar
// ve zaman aşımı sarmalayıcısı (/usr/bin/timeout) ile eşleşir.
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
		expanded := expandArgvForSudoers(a)
		for _, argv := range expanded {
			prefix := fmt.Sprintf("/usr/bin/timeout -k 5 %s ", strconv.Itoa(a.TimeoutSeconds))
			cmdSpec := prefix + strings.Join(argv, " ")
			if _, dup := seen[cmdSpec]; dup {
				continue
			}
			seen[cmdSpec] = struct{}{}
			_, _ = fmt.Fprintf(&b, "%s ALL=(root) NOPASSWD: %s\n", user, cmdSpec)
		}
	}
	return b.String()
}

func expandArgvForSudoers(a config.ActionSpec) [][]string {
	results := [][]string{make([]string, 0, len(a.Argv))}
	for i, arg := range a.Argv {
		if i == 0 || !strings.Contains(arg, "{{") {
			for idx := range results {
				results[idx] = append(results[idx], arg)
			}
			continue
		}
		// Parametre türünü kontrol et: enumerated ise her seçeneği ayrı satıra aç.
		var enumOpts []string
		for _, p := range a.Parameters {
			if arg == "{{"+p.Key+"}}" && p.Rule.Type == protocol.RuleEnumerated {
				enumOpts = p.Rule.Options
				break
			}
		}
		if len(enumOpts) > 0 {
			next := make([][]string, 0, len(results)*len(enumOpts))
			for _, base := range results {
				for _, opt := range enumOpts {
					cp := append([]string(nil), base...)
					cp = append(cp, opt)
					next = append(next, cp)
				}
			}
			results = next
			continue
		}
		for idx := range results {
			results[idx] = append(results[idx], "*")
		}
	}
	return results
}
