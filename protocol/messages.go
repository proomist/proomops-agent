package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// HPKE çıktı şifreleme sabitleri (P-23).
const (
	// HPKEOutputInfo, HPKE base mode bağlam bilgisidir.
	HPKEOutputInfo = "proomops/v1/command-output"
	// HPKEPublicKeySize, sıkıştırılmamış P-256 x963 açık anahtar uzunluğudur.
	HPKEPublicKeySize = 65
)

// HPKEOutputAAD, şifreli çıktının komut ve ajana bağlanmasını sağlayan ek doğrulama verisidir.
func HPKEOutputAAD(commandID, agentID string) []byte {
	return []byte("v1\n" + commandID + "\n" + agentID)
}

// Hello, ajanın bağlantı açılınca gönderdiği ilk çerçevenin yüküdür.
type Hello struct {
	AgentID      string `json:"agent_id"`
	AgentVersion string `json:"agent_version"`
	OS           string `json:"os"`   // runtime.GOOS
	Arch         string `json:"arch"` // runtime.GOARCH
}

// Heartbeat, ajanın canlılık sinyalidir.
type Heartbeat struct {
	SentAt int64 `json:"sent_at"` // Unix zamanı (saniye)
}

// LoadAverage, sistem yük ortalamalarıdır.
type LoadAverage struct {
	OneMinute      float64 `json:"one_minute"`
	FiveMinutes    float64 `json:"five_minutes"`
	FifteenMinutes float64 `json:"fifteen_minutes"`
	RunningTasks   int     `json:"running_tasks,omitempty"`
	TotalTasks     int     `json:"total_tasks,omitempty"`
}

// MemoryStats, bellek ve takas alanı ölçümleridir (bayt).
type MemoryStats struct {
	TotalBytes     uint64 `json:"total_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
	UsedBytes      uint64 `json:"used_bytes"`
	SwapTotalBytes uint64 `json:"swap_total_bytes"`
	SwapFreeBytes  uint64 `json:"swap_free_bytes"`
}

// DiskMountUsage, tek bir bağlama noktasının disk kullanımıdır (bayt).
type DiskMountUsage struct {
	Filesystem     string `json:"filesystem"`
	MountPoint     string `json:"mount_point"`
	TotalBytes     uint64 `json:"total_bytes"`
	UsedBytes      uint64 `json:"used_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
}

// NetInterfaceStats, bir ağ arayüzünün toplam gelen/giden bayt sayaçlarıdır.
type NetInterfaceStats struct {
	Name    string `json:"name"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// SystemdService, bir systemd biriminin durumudur.
type SystemdService struct {
	Name        string `json:"name"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Description string `json:"description,omitempty"`
}

// DockerContainer, bir Docker konteynerinin özet durumudur.
type DockerContainer struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Image          string   `json:"image"`
	State          string   `json:"state"`
	Status         string   `json:"status"`
	RestartCount   int      `json:"restart_count"`
	ComposeProject string   `json:"compose_project,omitempty"`
	Ports          []string `json:"ports,omitempty"`
}

// DockerStatus, sunucudaki Docker erişilebilirliği ve konteyner listesidir.
type DockerStatus struct {
	Status     string            `json:"status"` // "available" | "permission_denied" | "not_installed"
	Containers []DockerContainer `json:"containers,omitempty"`
}

// Metrics, ajanın yapısal metrik raporudur (M4-AJN-04).
type Metrics struct {
	CollectedAt     int64               `json:"collected_at"` // Unix zamanı (saniye)
	CPUUsagePercent float64             `json:"cpu_usage_percent"`
	Load            LoadAverage         `json:"load"`
	Memory          MemoryStats         `json:"memory"`
	Disks           []DiskMountUsage    `json:"disks"`
	Net             []NetInterfaceStats `json:"net"`
	Services        []SystemdService    `json:"services"`
	Docker          *DockerStatus       `json:"docker,omitempty"`
}

// ParameterRuleType, aksiyon parametre doğrulama kuralı türüdür (ActionParameterRule ile uyumlu).
type ParameterRuleType string

const (
	RuleSystemdUnit       ParameterRuleType = "systemd_unit"
	RuleContainerNameOrID ParameterRuleType = "container_name_or_id"
	RuleAbsoluteFilePath  ParameterRuleType = "absolute_file_path"
	RuleIntegerRange      ParameterRuleType = "integer_range"
	RuleEnumerated        ParameterRuleType = "enumerated"
	RuleIdentifier        ParameterRuleType = "identifier"
)

// ActionParameterRule, düz kablo biçimindeki parametre doğrulama kuralıdır.
type ActionParameterRule struct {
	Type    ParameterRuleType `json:"type"`
	Min     *int              `json:"min,omitempty"`
	Max     *int              `json:"max,omitempty"`
	Options []string          `json:"options,omitempty"`
}

// ActionParameterSpec, bir aksiyon parametresinin tanımıdır.
type ActionParameterSpec struct {
	Key          string              `json:"key"`
	Label        string              `json:"label"`
	Placeholder  string              `json:"placeholder,omitempty"`
	DefaultValue string              `json:"default_value,omitempty"`
	Rule         ActionParameterRule `json:"rule"`
}

// ActionDescriptor, ajanın yerel izin listesindeki bir aksiyonun istemciye sunulan özetidir.
type ActionDescriptor struct {
	ActionID        string                `json:"action_id"`
	Name            string                `json:"name"`
	Summary         string                `json:"summary,omitempty"`
	CommandTemplate string                `json:"command_template"`
	Parameters      []ActionParameterSpec `json:"parameters,omitempty"`
	Risk            Risk                  `json:"risk"`
	RequiresSudo    bool                  `json:"requires_sudo"`
	AllowWatch      bool                  `json:"allow_watch"`
	TimeoutSeconds  int                   `json:"timeout_seconds"`
}

// ActionList, ajanın imzalayarak Cloud'a ilettiği yerel izin listesi yüküdür.
type ActionList struct {
	V         int                `json:"v"`
	AgentID   string             `json:"agent_id"`
	UpdatedAt int64              `json:"updated_at"` // Unix zamanı (saniye)
	Actions   []ActionDescriptor `json:"actions"`
}

// SignedActions, TypeActions çerçevesinin yüküdür.
type SignedActions struct {
	Actions   []byte `json:"actions"`   // ActionList JSON baytları
	Signature []byte `json:"signature"` // Ajanın ECDSA P-256 ASN.1 DER imzası
}

// Risk, bir aksiyonun risk düzeyidir (06 D-06).
type Risk string

// Risk düzeyleri.
const (
	RiskR0 Risk = "R0"
	RiskR1 Risk = "R1"
	RiskR2 Risk = "R2"
	RiskR3 Risk = "R3"
)

// Origin, komutu imzalayan cihazın platformudur.
type Origin string

// Köken platformları.
const (
	OriginIOS     Origin = "ios"
	OriginIPadOS  Origin = "ipados"
	OriginWatchOS Origin = "watchos"
)

// CommandEnvelope, cihazın K-YETKİ (saatte KW-YETKİ) ile imzaladığı komut
// zarfıdır (08 §7.3). Cloud bu zarfı üretmez, değiştirmez ve imzalamaz.
type CommandEnvelope struct {
	V           int               `json:"v"`
	CommandID   string            `json:"command_id"`
	AgentID     string            `json:"agent_id"`
	ActionID    string            `json:"action_id"`
	Params      map[string]string `json:"params"`
	Risk        Risk              `json:"risk"`
	IssuedAt    int64             `json:"issued_at"`  // Unix zamanı (saniye)
	ExpiresAt   int64             `json:"expires_at"` // Unix zamanı (saniye); en fazla 60 sn sonrası
	Nonce       []byte            `json:"nonce"`      // 128 bit; JSON'da base64
	DeviceKeyID string            `json:"device_key_id"`
	Origin      Origin            `json:"origin"`
	ReplyKey    []byte            `json:"reply_key"` // 65 bayt x963 HPKE açık anahtarı; JSON'da base64
}

// SignedCommand, TypeCommand çerçevesinin yüküdür.
//
// Envelope, cihazın imzaladığı JSON baytlarını olduğu gibi taşır (JSON'da base64).
// Böylece Cloud zarfı yeniden kodlamadan aktarır ve ajan imzayı tam olarak
// imzalanan baytlar üzerinde doğrular.
type SignedCommand struct {
	Envelope  []byte `json:"envelope"`
	Signature []byte `json:"signature"`
}

// ErrDuplicateJSONKey, JSON nesnesinde yinelenen anahtar bulunduğunu belirtir.
var ErrDuplicateJSONKey = errors.New("protocol: yinelenen JSON anahtarı")

// DecodeEnvelope, zarfı katı kurallarla çözer (bilinmeyen alan ve yinelenen
// anahtar reddi) ve sürümünü denetler. İmzayı DOĞRULAMAZ; ajan, zarfın
// içeriğine güvenmeden önce 08 §7.3'teki doğrulama sırasını uygulamak zorundadır.
func (s SignedCommand) DecodeEnvelope() (CommandEnvelope, error) {
	if err := rejectDuplicateJSONKeys(s.Envelope); err != nil {
		return CommandEnvelope{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(s.Envelope))
	dec.DisallowUnknownFields()
	var env CommandEnvelope
	if err := dec.Decode(&env); err != nil {
		return CommandEnvelope{}, fmt.Errorf("protocol: komut zarfı çözülemedi: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return CommandEnvelope{}, errors.New("protocol: komut zarfında fazladan veri var")
	}
	if err := CheckVersion(env.V); err != nil {
		return CommandEnvelope{}, err
	}
	return env, nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("protocol: geçersiz JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("protocol: geçersiz JSON anahtarı: %w", err)
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("protocol: JSON anahtarı dizge değil")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("%w: %q", ErrDuplicateJSONKey, key)
			}
			seen[key] = struct{}{}
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		// Kapanış '}'
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("protocol: JSON nesnesi kapanmadı: %w", err)
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		// Kapanış ']'
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("protocol: JSON dizisi kapanmadı: %w", err)
		}
	}
	return nil
}

// CommandStatus, bir komutun ajan tarafındaki sonucudur.
type CommandStatus string

// Komut sonuç durumları.
const (
	StatusSucceeded CommandStatus = "succeeded"
	StatusFailed    CommandStatus = "failed"
	StatusRejected  CommandStatus = "rejected" // doğrulama sırasından geçmedi; komut çalışmadı
	StatusTimedOut  CommandStatus = "timed_out"
)

// DecryptedOutput, CommandResult.EncryptedOutput çözüldüğünde elde edilen
// yapılı komut çıktısıdır (P-23).
type DecryptedOutput struct {
	V               int    `json:"v"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
	DurationMS      int64  `json:"duration_ms"`
}

// CommandResult, ajanın komut sonucu kaydıdır. Çıktı, isteyen cihazın
// ReplyKey anahtarına HPKE ile şifrelenmiş olarak taşınır; Cloud düz çıktıyı
// görmez (08 §7.2).
type CommandResult struct {
	V               int           `json:"v"`
	CommandID       string        `json:"command_id"`
	AgentID         string        `json:"agent_id"`
	DeviceKeyID     string        `json:"device_key_id,omitempty"`
	Status          CommandStatus `json:"status"`
	ExitCode        int           `json:"exit_code"`
	RejectReason    string        `json:"reject_reason,omitempty"`
	EncryptedOutput []byte        `json:"encrypted_output,omitempty"` // enc(65B) || ciphertext || tag(16B)
	FinishedAt      int64         `json:"finished_at"`                // Unix zamanı (saniye)
}

// DeviceRevocation, yetkili bir cihazın K-YETKİ ile imzaladığı cihaz iptal yüküdür (M4-AJN-15).
type DeviceRevocation struct {
	V           int    `json:"v"`
	AgentID     string `json:"agent_id"`
	TargetKeyID string `json:"target_key_id"`
	IssuerKeyID string `json:"issuer_key_id"`
	IssuedAt    int64  `json:"issued_at"`
	Nonce       []byte `json:"nonce"`
}

// SignedDeviceRevocation, TypeDeviceRevoke çerçevesinin yüküdür.
type SignedDeviceRevocation struct {
	Revocation []byte `json:"revocation"` // DeviceRevocation JSON baytları
	Signature  []byte `json:"signature"`  // IssuerKeyID'nin ECDSA P-256 ASN.1 DER imzası
}

// DeviceAuthorization, yetkili bir cihazın K-YETKİ ile imzaladığı yeni cihaz
// ekleme yüküdür (M4-AJN-08). Cloud tek başına cihaz ekleyemez.
type DeviceAuthorization struct {
	V             int    `json:"v"`
	AgentID       string `json:"agent_id"`
	NewKeyX963    []byte `json:"new_key_x963"` // 65 bayt x963 açık anahtar
	NewLabel      string `json:"new_label,omitempty"`
	AllowedOrigin Origin `json:"allowed_origin,omitempty"`
	IssuerKeyID   string `json:"issuer_key_id"`
	IssuedAt      int64  `json:"issued_at"`
	Nonce         []byte `json:"nonce"`
}

// SignedDeviceAuthorization, TypeDeviceAuth çerçevesinin yüküdür.
type SignedDeviceAuthorization struct {
	Authorization []byte `json:"authorization"` // DeviceAuthorization JSON baytları
	Signature     []byte `json:"signature"`     // IssuerKeyID'nin ECDSA P-256 ASN.1 DER imzası
}

// SignedResult, TypeCommandResult çerçevesinin yüküdür. Result, ajanın kendi
// imza anahtarıyla imzaladığı CommandResult JSON baytlarıdır.
type SignedResult struct {
	Result    []byte `json:"result"`
	Signature []byte `json:"signature"`
}

// EnrollRequest, EnrollPath uç noktasına gönderilen kayıt isteğidir (08 §7.4).
type EnrollRequest struct {
	V            int    `json:"v"`
	Token        string `json:"token"`          // tek kullanımlık kurulum token'ı; gizlidir
	CSRPEM       string `json:"csr_pem"`        // mTLS istemci sertifikası için CSR
	AgentSignKey []byte `json:"agent_sign_key"` // 65 bayt x963 açık anahtarı; JSON'da base64
	AgentVersion string `json:"agent_version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
}

// LogValue, isteğin günlüğe token'sız yazılmasını sağlar (11 §6).
func (r EnrollRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("v", r.V),
		slog.String("agent_version", r.AgentVersion),
		slog.String("os", r.OS),
		slog.String("arch", r.Arch),
	)
}

// EnrollResponse, başarılı kayıt yanıtıdır.
type EnrollResponse struct {
	V             int    `json:"v"`
	AgentID       string `json:"agent_id"`
	ClientCertPEM string `json:"client_cert_pem"`
}
