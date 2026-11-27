// Package protocol, Proomops Agent ile Proomops Cloud arasındaki iletişimin
// sürümlü mesaj tiplerini tanımlar.
//
// Bu paket ajan deposunda durur ve Cloud tarafından içe aktarılır (06 D-34).
// Yalnızca veri tipleri, sabitler ve sürüm denetimi içerir; imza doğrulama,
// HPKE şifreleme ve bağlantı yönetimi bu paketin işi değildir (bkz. 08 §7,
// 09 M4-AJN).
//
// Uyumluluk kuralı: Version değeri değişmeden alan silinmez, alanın anlamı
// veya JSON adı değiştirilmez. Yalnızca isteğe bağlı (omitempty) yeni alan
// eklenebilir. Bunun dışındaki her değişiklik Version değerini artırır.
package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Version, bu paketin konuştuğu protokol sürümüdür. Her çerçevenin ve
// komut zarfının "v" alanında taşınır (08 §7.3).
const Version = 1

// HTTP yolları (08 §4.4).
const (
	// EnrollPath, ajanın tek kullanımlık token ile kaydolduğu uç noktadır.
	EnrollPath = "/agent/v1/enroll"
	// StreamPath, ajanın açtığı kalıcı, dışa doğru mTLS WebSocket bağlantısıdır.
	StreamPath = "/agent/v1/stream"
)

// ErrUnsupportedVersion, karşı tarafın bilinmeyen bir protokol sürümü
// kullandığını belirtir.
var ErrUnsupportedVersion = errors.New("protocol: desteklenmeyen sürüm")

// ErrUnknownType, çerçevenin bilinmeyen bir mesaj türü taşıdığını belirtir.
var ErrUnknownType = errors.New("protocol: bilinmeyen mesaj türü")

// CheckVersion, v bu paketin desteklediği sürüm değilse hata döner.
func CheckVersion(v int) error {
	if v != Version {
		return fmt.Errorf("%w: %d (desteklenen: %d)", ErrUnsupportedVersion, v, Version)
	}
	return nil
}

// MessageType, WebSocket akışındaki bir çerçevenin türüdür.
type MessageType string

// Akış mesaj türleri. Yön, her sabitin yanında belirtilmiştir.
const (
	TypeHello         MessageType = "hello"            // ajan → Cloud, bağlantı açılınca ilk çerçeve
	TypeHeartbeat     MessageType = "heartbeat"        // ajan → Cloud, canlılık sinyali
	TypeMetrics       MessageType = "metrics"          // ajan → Cloud, metrik raporu
	TypeActions       MessageType = "actions"          // ajan → Cloud, ajan imzalı yerel izin listesi
	TypeCommand       MessageType = "command"          // Cloud → ajan, cihaz imzalı komut (değiştirilmeden aktarılır)
	TypeCommandResult MessageType = "command_result"   // ajan → Cloud, ajan imzalı komut sonucu
	TypeDeviceAuth    MessageType = "device_authorize" // Cloud → ajan, yetkili cihaz imzalı yeni cihaz ekleme
	TypeDeviceRevoke  MessageType = "device_revoke"    // Cloud → ajan, yetkili cihaz imzalı cihaz iptali
)

// Known, t bu sürümde tanımlı bir mesaj türüyse true döner.
func (t MessageType) Known() bool {
	switch t {
	case TypeHello, TypeHeartbeat, TypeMetrics, TypeActions, TypeCommand, TypeCommandResult, TypeDeviceAuth, TypeDeviceRevoke:
		return true
	}
	return false
}

// Frame, WebSocket akışındaki her mesajın dış zarfıdır.
type Frame struct {
	V       int             `json:"v"`
	Type    MessageType     `json:"type"`
	ID      string          `json:"id,omitempty"` // isteğe bağlı ilişkilendirme kimliği
	Payload json.RawMessage `json:"payload,omitempty"`
}

// NewFrame, payload değerini JSON'a çevirip geçerli sürümle bir çerçeve üretir.
func NewFrame(t MessageType, id string, payload any) (Frame, error) {
	if !t.Known() {
		return Frame{}, fmt.Errorf("%w: %q", ErrUnknownType, t)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Frame{}, fmt.Errorf("protocol: %s yükü kodlanamadı: %w", t, err)
	}
	return Frame{V: Version, Type: t, ID: id, Payload: raw}, nil
}

// Validate, çerçevenin sürümünü ve türünü denetler.
func (f Frame) Validate() error {
	if err := CheckVersion(f.V); err != nil {
		return err
	}
	if !f.Type.Known() {
		return fmt.Errorf("%w: %q", ErrUnknownType, f.Type)
	}
	return nil
}

// Decode, çerçeveyi doğrular ve yükü dst içine çözer.
func (f Frame) Decode(dst any) error {
	if err := f.Validate(); err != nil {
		return err
	}
	if err := json.Unmarshal(f.Payload, dst); err != nil {
		return fmt.Errorf("protocol: %s yükü çözülemedi: %w", f.Type, err)
	}
	return nil
}
