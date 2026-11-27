// Package sudoers, Proomops Agent'ın ayrıcalıksız sistem kullanıcısı için
// yalnızca actions.yaml içindeki izinli aksiyonları kapsayan kısıtlı sudoers
// kuralları üretir (M4-AJN-14).
package sudoers

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/protocol"
)

var reValidUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Generate, actions içindeki requires_sudo=true aksiyonlar için en dar kapsamlı
// NOPASSWD kurallarını üretir. enumerated parametreleri '*' yerine tek tek açar,
// sudoers(5) özel karakterlerini kaçar ve /usr/bin/timeout ile eşleşir.
func Generate(user string, actions *config.ActionSet) (string, error) {
	if user == "" {
		user = "proomops-agent"
	}
	if !reValidUser.MatchString(user) {
		return "", fmt.Errorf("sudoers: geçersiz kullanıcı adı: %q", user)
	}

	var b strings.Builder
	b.WriteString("# Proomops Agent tarafından üretilmiştir — elle düzenlemeyin.\n")
	b.WriteString("Defaults:" + user + " !requiretty\n")

	if actions == nil {
		return b.String(), nil
	}

	seen := make(map[string]struct{})
	for _, a := range actions.Ordered {
		if !a.RequiresSudo || len(a.Argv) == 0 {
			continue
		}
		expanded, err := expandArgvForSudoers(a)
		if err != nil {
			return "", fmt.Errorf("sudoers: %s: %w", a.ID, err)
		}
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
	return b.String(), nil
}

// ValidateWithVisudo, üretilen sudoers metnini `visudo -cf -` ile doğrular.
func ValidateWithVisudo(ctx context.Context, content string) error {
	visudoPath, err := exec.LookPath("visudo")
	if err != nil {
		// macOS'ta visudo genellikle /usr/sbin altındadır.
		if _, statErr := exec.CommandContext(ctx, "/usr/sbin/visudo", "-V").Output(); statErr == nil {
			visudoPath = "/usr/sbin/visudo"
		} else {
			return fmt.Errorf("sudoers: visudo bulunamadı: %w", err)
		}
	}
	// #nosec G204 -- sabit visudo -cf - sözdizimi denetimi
	cmd := exec.CommandContext(ctx, visudoPath, "-cf", "-")
	cmd.Stdin = strings.NewReader(content)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sudoers: visudo doğrulaması başarısız (%w): %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func expandArgvForSudoers(a config.ActionSpec) ([][]string, error) {
	results := [][]string{make([]string, 0, len(a.Argv))}
	for i, arg := range a.Argv {
		if i == 0 || !strings.Contains(arg, "{{") {
			escaped, err := escapeSudoersToken(arg)
			if err != nil {
				return nil, err
			}
			for idx := range results {
				results[idx] = append(results[idx], escaped)
			}
			continue
		}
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
					escaped, err := escapeSudoersToken(opt)
					if err != nil {
						return nil, err
					}
					cp := append([]string(nil), base...)
					cp = append(cp, escaped)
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
	return results, nil
}

// escapeSudoersToken, sudoers(5) içinde özel anlam taşıyan \, :, ,, = karakterlerini
// ters bölü ile kaçar; boşluk ve kontrol karakterlerini reddeder.
func escapeSudoersToken(s string) (string, error) {
	if s == "" {
		return "", errors.New("boş sudoers argümanı")
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return "", fmt.Errorf("sudoers argümanında boşluk veya kontrol karakteri yasak: %q", s)
		}
		switch c {
		case '\\', ':', ',', '=':
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}
