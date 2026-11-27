// Package executor, komut zarfı doğrulamasını (08 §7.3), parametre kural
// denetimini, kabuksuz argv çalıştırmayı ve HPKE şifreli/imzalı sonuç üretimini yapar.
package executor

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/protocol"
)

var (
	reSystemdUnit       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}$`)
	reContainerNameOrID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	reIdentifier        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	rePlaceholder       = regexp.MustCompile(`\{\{([A-Za-z0-9_]+)\}\}`)
)

var (
	ErrInvalidParam = errors.New("executor: parametre kurala uymuyor")
	ErrUnknownParam = errors.New("executor: tanımsız parametre")
	ErrMissingParam = errors.New("executor: eksik parametre")
)

// ValidateParam, verilen değerin ActionParameterRule kuralına uyup uymadığını denetler.
// Tüm kurallar bayrak enjeksiyonunu (leading '-') ve kontrol karakterlerini reddeder.
func ValidateParam(rule protocol.ActionParameterRule, val string) error {
	if val == "" {
		return fmt.Errorf("%w: boş değer", ErrInvalidParam)
	}
	for i := 0; i < len(val); i++ {
		if val[i] < 0x20 || val[i] == 0x7f {
			return fmt.Errorf("%w: kontrol karakteri içeriyor", ErrInvalidParam)
		}
	}

	switch rule.Type {
	case protocol.RuleSystemdUnit:
		if !reSystemdUnit.MatchString(val) || strings.Contains(val, "..") {
			return fmt.Errorf("%w: geçersiz systemd birimi", ErrInvalidParam)
		}
		return nil

	case protocol.RuleContainerNameOrID:
		if !reContainerNameOrID.MatchString(val) || strings.Contains(val, "..") {
			return fmt.Errorf("%w: geçersiz konteyner adı/kimliği", ErrInvalidParam)
		}
		return nil

	case protocol.RuleAbsoluteFilePath:
		if len(val) > 512 || !strings.HasPrefix(val, "/") {
			return fmt.Errorf("%w: mutlak yol '/' ile başlamalı", ErrInvalidParam)
		}
		if strings.ContainsAny(val, " \t\r\n") {
			return fmt.Errorf("%w: dosya yolunda boşluk olamaz", ErrInvalidParam)
		}
		for _, seg := range strings.Split(val, "/") {
			if seg == ".." {
				return fmt.Errorf("%w: '..' yol bileşeni yasak", ErrInvalidParam)
			}
		}
		cleaned := path.Clean(val)
		if !strings.HasPrefix(cleaned, "/") {
			return fmt.Errorf("%w: geçersiz yol", ErrInvalidParam)
		}
		return nil

	case protocol.RuleIntegerRange:
		if rule.Min == nil || rule.Max == nil {
			return fmt.Errorf("%w: aralık tanımı eksik", ErrInvalidParam)
		}
		n, err := strconv.Atoi(val)
		if err != nil || strconv.Itoa(n) != val {
			return fmt.Errorf("%w: geçersiz tamsayı", ErrInvalidParam)
		}
		if n < *rule.Min || n > *rule.Max {
			return fmt.Errorf("%w: değer [%d, %d] aralığı dışında", ErrInvalidParam, *rule.Min, *rule.Max)
		}
		return nil

	case protocol.RuleEnumerated:
		for _, opt := range rule.Options {
			if val == opt {
				return nil
			}
		}
		return fmt.Errorf("%w: izinli seçeneklerden biri değil", ErrInvalidParam)

	case protocol.RuleIdentifier:
		if !reIdentifier.MatchString(val) || strings.Contains(val, "..") {
			return fmt.Errorf("%w: geçersiz tanımlayıcı", ErrInvalidParam)
		}
		return nil

	default:
		return fmt.Errorf("%w: bilinmeyen kural türü %q", ErrInvalidParam, rule.Type)
	}
}

// RenderArgv, tüm parametreleri doğrulayıp kabuksuz argv dizisini üretir.
func RenderArgv(spec config.ActionSpec, params map[string]string) ([]string, error) {
	// Bilinmeyen parametre reddi
	for k := range params {
		if _, ok := spec.ParamSpec(k); !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownParam, k)
		}
	}
	// Beklenen her parametre doğrulanmalı
	validated := make(map[string]string, len(spec.Parameters))
	for _, p := range spec.Parameters {
		val, ok := params[p.Key]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrMissingParam, p.Key)
		}
		if err := ValidateParam(p.Rule, val); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Key, err)
		}
		validated[p.Key] = val
	}

	out := make([]string, 0, len(spec.Argv)+6)
	if spec.RequiresSudo {
		// sudo altındaki root yetkili alt sürecin de zaman aşımında kesin ölmesi için
		// mutlak yolla /usr/bin/sudo ve /usr/bin/timeout ile sarmalanır.
		out = append(out, "/usr/bin/sudo", "-n", "--", "/usr/bin/timeout", "-k", "5", strconv.Itoa(spec.TimeoutSeconds))
	}
	for _, arg := range spec.Argv {
		rendered := rePlaceholder.ReplaceAllStringFunc(arg, func(match string) string {
			key := match[2 : len(match)-2]
			return validated[key]
		})
		out = append(out, rendered)
	}
	return out, nil
}
