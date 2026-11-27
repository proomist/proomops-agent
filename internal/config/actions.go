package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/proomist/proomops-agent/protocol"
)

var placeholderRe = regexp.MustCompile(`\{\{([A-Za-z0-9_]+)\}\}`)

// ActionsFile, /etc/proomops-agent/actions.yaml kök yapısıdır.
type ActionsFile struct {
	Version int          `yaml:"version"`
	Actions []ActionSpec `yaml:"actions"`
}

// ActionSpec, yerel izin listesindeki tek bir aksiyon tanımıdır.
type ActionSpec struct {
	ID              string            `yaml:"id"`
	Name            string            `yaml:"name"`
	Summary         string            `yaml:"summary"`
	CommandTemplate string            `yaml:"command_template"`
	Argv            []string          `yaml:"argv"`
	Parameters      []ActionParamYAML `yaml:"parameters"`
	Risk            protocol.Risk     `yaml:"risk"`
	RequiresSudo    bool              `yaml:"requires_sudo"`
	AllowWatch      bool              `yaml:"allow_watch"`
	TimeoutSeconds  int               `yaml:"timeout_seconds"`
	paramIndex      map[string]ActionParamYAML
}

// ActionParamYAML, actions.yaml içindeki parametre tanımıdır.
type ActionParamYAML struct {
	Key          string                       `yaml:"key"`
	Label        string                       `yaml:"label"`
	Placeholder  string                       `yaml:"placeholder"`
	DefaultValue string                       `yaml:"default_value"`
	Rule         protocol.ActionParameterRule `yaml:"rule"`
}

// ActionSet, doğrulanmış aksiyonların hızlı arama haritasıdır.
type ActionSet struct {
	Ordered []ActionSpec
	byID    map[string]ActionSpec
}

// LoadActions, verilen YAML dosyasını okuyup sıkı biçimde doğrular.
func LoadActions(path string) (*ActionSet, error) {
	// #nosec G304 -- yol yapılandırmadaki ActionsFile'dan gelir
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmtErr("actions.yaml okunamadı", err)
	}
	return ParseActionsYAML(data)
}

// ParseActionsYAML, YAML baytlarını ayrıştırır ve tüm kuralları denetler.
func ParseActionsYAML(data []byte) (*ActionSet, error) {
	var af ActionsFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&af); err != nil {
		return nil, fmtErr("actions.yaml ayrıştırılamadı", err)
	}
	if af.Version != 1 {
		return nil, fmt.Errorf("config: desteklenmeyen actions.yaml sürümü: %d", af.Version)
	}

	set := &ActionSet{
		Ordered: make([]ActionSpec, 0, len(af.Actions)),
		byID:    make(map[string]ActionSpec, len(af.Actions)),
	}
	for i, a := range af.Actions {
		if err := validateAction(&a); err != nil {
			return nil, fmt.Errorf("config: actions[%d] (%q): %w", i, a.ID, err)
		}
		if _, dup := set.byID[a.ID]; dup {
			return nil, fmt.Errorf("config: yinelenen action_id: %q", a.ID)
		}
		set.Ordered = append(set.Ordered, a)
		set.byID[a.ID] = a
	}
	return set, nil
}

func validateAction(a *ActionSpec) error {
	if a.ID == "" {
		return errors.New("id boş olamaz")
	}
	if a.Name == "" {
		a.Name = a.ID
	}
	if len(a.Argv) == 0 {
		return errors.New("argv boş olamaz")
	}
	if !filepath.IsAbs(a.Argv[0]) {
		return fmt.Errorf("argv[0] mutlak yol olmalı: %q", a.Argv[0])
	}
	switch a.Risk {
	case protocol.RiskR1, protocol.RiskR2, protocol.RiskR3:
	default:
		return fmt.Errorf("geçersiz risk düzeyi %q (R1, R2 veya R3 olmalı)", a.Risk)
	}
	if a.TimeoutSeconds <= 0 {
		a.TimeoutSeconds = 30
	}
	if a.TimeoutSeconds < 5 {
		a.TimeoutSeconds = 5
	}
	if a.TimeoutSeconds > 600 {
		a.TimeoutSeconds = 600
	}

	a.paramIndex = make(map[string]ActionParamYAML, len(a.Parameters))
	for _, p := range a.Parameters {
		if p.Key == "" {
			return errors.New("parametre anahtarı boş olamaz")
		}
		if _, dup := a.paramIndex[p.Key]; dup {
			return fmt.Errorf("yinelenen parametre: %q", p.Key)
		}
		if err := validateParamRule(p.Rule); err != nil {
			return fmt.Errorf("parametre %q: %w", p.Key, err)
		}
		a.paramIndex[p.Key] = p
	}

	for _, arg := range a.Argv {
		for _, m := range placeholderRe.FindAllStringSubmatch(arg, -1) {
			if _, ok := a.paramIndex[m[1]]; !ok {
				return fmt.Errorf("argv içinde tanımsız parametre yer tutucusu: %q", m[1])
			}
		}
	}
	if a.CommandTemplate == "" {
		a.CommandTemplate = strings.Join(a.Argv, " ")
	}
	return nil
}

func validateParamRule(r protocol.ActionParameterRule) error {
	switch r.Type {
	case protocol.RuleSystemdUnit,
		protocol.RuleContainerNameOrID,
		protocol.RuleAbsoluteFilePath,
		protocol.RuleIdentifier:
		return nil
	case protocol.RuleIntegerRange:
		if r.Min == nil || r.Max == nil || *r.Min > *r.Max {
			return errors.New("integer_range için geçerli min/max gerekli")
		}
		return nil
	case protocol.RuleEnumerated:
		if len(r.Options) == 0 {
			return errors.New("enumerated için en az bir seçenek gerekli")
		}
		return nil
	default:
		return fmt.Errorf("bilinmeyen parametre kuralı: %q", r.Type)
	}
}

// Lookup, actionID için tanımlı aksiyonu döner.
func (s *ActionSet) Lookup(actionID string) (ActionSpec, bool) {
	if s == nil {
		return ActionSpec{}, false
	}
	a, ok := s.byID[actionID]
	return a, ok
}

// ParamSpec, bir aksiyonun belirli parametresini döner.
func (a ActionSpec) ParamSpec(key string) (ActionParamYAML, bool) {
	p, ok := a.paramIndex[key]
	return p, ok
}

// ToDescriptors, Cloud'a ve uygulamaya gönderilecek ActionDescriptor listesini üretir.
func (s *ActionSet) ToDescriptors() []protocol.ActionDescriptor {
	if s == nil {
		return nil
	}
	out := make([]protocol.ActionDescriptor, 0, len(s.Ordered))
	for _, a := range s.Ordered {
		params := make([]protocol.ActionParameterSpec, 0, len(a.Parameters))
		for _, p := range a.Parameters {
			params = append(params, protocol.ActionParameterSpec{
				Key:          p.Key,
				Label:        p.Label,
				Placeholder:  p.Placeholder,
				DefaultValue: p.DefaultValue,
				Rule:         p.Rule,
			})
		}
		out = append(out, protocol.ActionDescriptor{
			ActionID:        a.ID,
			Name:            a.Name,
			Summary:         a.Summary,
			CommandTemplate: a.CommandTemplate,
			Parameters:      params,
			Risk:            a.Risk,
			RequiresSudo:    a.RequiresSudo,
			AllowWatch:      a.AllowWatch,
			TimeoutSeconds:  a.TimeoutSeconds,
		})
	}
	return out
}
