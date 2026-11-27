package executor

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/internal/crypto"
	"github.com/proomist/proomops-agent/internal/store"
	"github.com/proomist/proomops-agent/protocol"
)

const (
	// MaxEnvelopeLifetimeSeconds, zarfın en fazla geçerlilik süresidir (08 §7.3).
	MaxEnvelopeLifetimeSeconds = 60
	// MaxClockSkewSeconds, cihaz ile sunucu arasındaki izinli saat farkıdır.
	MaxClockSkewSeconds = 30
)

// Ret nedeni sabitleri (günlük ve denetim için; sır içermez).
const (
	RejectBadEnvelope     = "bad_envelope"
	RejectWrongAgent      = "wrong_agent"
	RejectUnknownDevice   = "unknown_device"
	RejectRevokedDevice   = "revoked_device"
	RejectBadSignature    = "bad_signature"
	RejectExpired         = "expired"
	RejectInvalidLifetime = "invalid_lifetime"
	RejectReplayNonce     = "replay_nonce"
	RejectUnknownAction   = "unknown_action"
	RejectRiskMismatch    = "risk_mismatch"
	RejectOriginDenied    = "origin_denied"
	RejectInvalidParams   = "invalid_params"
)

// Runner, kabuksuz argv çalıştırma soyutlamasıdır (testlerde taklit edilebilir).
type Runner func(ctx context.Context, argv []string, maxOutputBytes int) (ExecOutput, error)

// ExecOutput, tek bir komut yürütmesinin ham çıktısıdır.
type ExecOutput struct {
	ExitCode        int
	Stdout          string
	Stderr          string
	StdoutTruncated bool
	StderrTruncated bool
	TimedOut        bool
	DurationMS      int64
}

// Executor, 08 §7.3 doğrulama sırasını uygular, izinli aksiyonları çalıştırır
// ve sonucu HPKE ile şifreleyip imzalar.
type Executor struct {
	agentID        string
	signKey        *ecdsa.PrivateKey
	devices        *store.DeviceStore
	nonces         *store.NonceStore
	actions        *config.ActionSet
	maxOutputBytes int
	now            func() int64
	runner         Runner
}

// New, varsayılan OS süreç çalıştırıcısı ile yeni bir Executor oluşturur.
func New(
	agentID string,
	signKey *ecdsa.PrivateKey,
	devices *store.DeviceStore,
	nonces *store.NonceStore,
	actions *config.ActionSet,
	maxOutputBytes int,
) *Executor {
	if maxOutputBytes <= 0 {
		maxOutputBytes = config.DefaultMaxOutputBytes
	}
	return &Executor{
		agentID:        agentID,
		signKey:        signKey,
		devices:        devices,
		nonces:         nonces,
		actions:        actions,
		maxOutputBytes: maxOutputBytes,
		now:            func() int64 { return time.Now().Unix() },
		runner:         runOSCommand,
	}
}

// Execute, SignedCommand zarfını 08 §7.3 sırasıyla doğrular, çalıştırır ve
// imzalı SignedResult döner.
func (e *Executor) Execute(ctx context.Context, sc protocol.SignedCommand) (protocol.SignedResult, protocol.CommandResult, error) {
	now := e.now()

	// 1. Katı JSON zarf çözümleme
	env, err := sc.DecodeEnvelope()
	if err != nil {
		return e.signedReject("", "", RejectBadEnvelope, now)
	}
	if env.CommandID == "" || len(env.ReplyKey) != protocol.HPKEPublicKeySize {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectBadEnvelope, now)
	}
	if env.AgentID != e.agentID {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectWrongAgent, now)
	}

	// 2. Yetkili cihaz listesinde mi?
	dev, pubKey, err := e.devices.LookupDevice(env.DeviceKeyID)
	if err != nil {
		if errors.Is(err, store.ErrDeviceRevoked) {
			return e.signedReject(env.CommandID, env.DeviceKeyID, RejectRevokedDevice, now)
		}
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectUnknownDevice, now)
	}

	// 3. İmza geçerli mi? (Tam ham env baytları üzerinde)
	if !crypto.VerifyASN1(pubKey, sc.Envelope, sc.Signature) {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectBadSignature, now)
	}

	// 4. Kayıtlı cihazın köken kısıtına uyuyor mu?
	if dev.AllowedOrigin != "" && env.Origin != dev.AllowedOrigin {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectOriginDenied, now)
	}

	// 5. Süre dolmamış mı ve ömür en fazla 60 sn mi?
	if env.ExpiresAt < now {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectExpired, now)
	}
	if env.ExpiresAt <= env.IssuedAt ||
		env.ExpiresAt-env.IssuedAt > MaxEnvelopeLifetimeSeconds ||
		env.IssuedAt > now+MaxClockSkewSeconds {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectInvalidLifetime, now)
	}

	// 6. Nonce daha önce görülmüş mü?
	if err := e.nonces.CheckAndRecord(env.Nonce, env.ExpiresAt, now); err != nil {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectReplayNonce, now)
	}

	// 7. action_id yerel izin listesinde mi?
	spec, ok := e.actions.Lookup(env.ActionID)
	if !ok {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectUnknownAction, now)
	}

	// 8. Risk düzeyi ve köken (ör. saat) bu aksiyon için izinli mi?
	if env.Risk == protocol.RiskR0 || env.Risk != spec.Risk {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectRiskMismatch, now)
	}
	if env.Origin == protocol.OriginWatchOS && !spec.AllowWatch {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectOriginDenied, now)
	}

	// 9. Parametreler kurallara uyuyor mu?
	argv, err := RenderArgv(spec, env.Params)
	if err != nil {
		return e.signedReject(env.CommandID, env.DeviceKeyID, RejectInvalidParams, now)
	}

	// Tüm doğrulamalar geçti — komutu çalıştır.
	cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancel()

	out, runErr := e.runner(cmdCtx, argv, e.maxOutputBytes)

	status := protocol.StatusSucceeded
	if out.TimedOut {
		status = protocol.StatusTimedOut
	} else if runErr != nil || out.ExitCode != 0 {
		status = protocol.StatusFailed
	}

	plainOut := protocol.DecryptedOutput{
		V:               protocol.Version,
		Stdout:          strings.ToValidUTF8(out.Stdout, "\uFFFD"),
		Stderr:          strings.ToValidUTF8(out.Stderr, "\uFFFD"),
		StdoutTruncated: out.StdoutTruncated,
		StderrTruncated: out.StderrTruncated,
		DurationMS:      out.DurationMS,
	}
	plainJSON, err := json.Marshal(plainOut)
	if err != nil {
		return protocol.SignedResult{}, protocol.CommandResult{}, fmt.Errorf("executor: çıktı kodlanamadı: %w", err)
	}

	sealed, err := crypto.SealOutput(env.ReplyKey, env.CommandID, e.agentID, plainJSON)
	if err != nil {
		return protocol.SignedResult{}, protocol.CommandResult{}, fmt.Errorf("executor: çıktı şifrelenemedi: %w", err)
	}

	res := protocol.CommandResult{
		V:               protocol.Version,
		CommandID:       env.CommandID,
		AgentID:         e.agentID,
		DeviceKeyID:     env.DeviceKeyID,
		Status:          status,
		ExitCode:        out.ExitCode,
		EncryptedOutput: sealed,
		FinishedAt:      e.now(),
	}
	signed, err := e.signResult(res)
	return signed, res, err
}

// RevokeDevice, yetkili bir cihazın K-YETKİ imzasıyla gelen uzak cihaz iptalini
// doğrular ve DeviceStore üzerinde anında uygular (M4-AJN-15).
func (e *Executor) RevokeDevice(sdr protocol.SignedDeviceRevocation) (string, error) {
	var rev protocol.DeviceRevocation
	dec := json.NewDecoder(bytes.NewReader(sdr.Revocation))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rev); err != nil {
		return "", fmt.Errorf("executor: iptal yükü çözülemedi: %w", err)
	}
	if err := protocol.CheckVersion(rev.V); err != nil {
		return "", err
	}
	if rev.AgentID != e.agentID || rev.TargetKeyID == "" || rev.IssuerKeyID == "" {
		return "", errors.New("executor: eksik veya uyumsuz iptal alanları")
	}
	_, issuerPub, err := e.devices.LookupDevice(rev.IssuerKeyID)
	if err != nil {
		return "", fmt.Errorf("executor: iptal imzalayanı yetkisiz: %w", err)
	}
	if !crypto.VerifyASN1(issuerPub, sdr.Revocation, sdr.Signature) {
		return "", errors.New("executor: iptal imzası geçersiz")
	}
	now := e.now()
	if rev.IssuedAt > now+MaxClockSkewSeconds || now-rev.IssuedAt > MaxEnvelopeLifetimeSeconds {
		return "", errors.New("executor: iptal zaman damgası geçersiz")
	}
	if err := e.nonces.CheckAndRecord(rev.Nonce, rev.IssuedAt+MaxEnvelopeLifetimeSeconds, now); err != nil {
		return "", err
	}
	if err := e.devices.Revoke(rev.TargetKeyID); err != nil {
		return "", err
	}
	return rev.TargetKeyID, nil
}

// AuthorizeDevice, zaten yetkili bir cihazın K-YETKİ imzasıyla yeni bir cihazı
// yerel DeviceStore'a ekler (M4-AJN-08). Cloud tek başına cihaz ekleyemez.
func (e *Executor) AuthorizeDevice(sda protocol.SignedDeviceAuthorization) (string, error) {
	var auth protocol.DeviceAuthorization
	dec := json.NewDecoder(bytes.NewReader(sda.Authorization))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&auth); err != nil {
		return "", fmt.Errorf("executor: yetkilendirme yükü çözülemedi: %w", err)
	}
	if err := protocol.CheckVersion(auth.V); err != nil {
		return "", err
	}
	if auth.AgentID != e.agentID || len(auth.NewKeyX963) != protocol.HPKEPublicKeySize || auth.IssuerKeyID == "" {
		return "", errors.New("executor: eksik veya uyumsuz yetkilendirme alanları")
	}
	_, issuerPub, err := e.devices.LookupDevice(auth.IssuerKeyID)
	if err != nil {
		return "", fmt.Errorf("executor: yetkilendiren cihaz geçersiz: %w", err)
	}
	if !crypto.VerifyASN1(issuerPub, sda.Authorization, sda.Signature) {
		return "", errors.New("executor: yetkilendirme imzası geçersiz")
	}
	now := e.now()
	if auth.IssuedAt > now+MaxClockSkewSeconds || now-auth.IssuedAt > MaxEnvelopeLifetimeSeconds {
		return "", errors.New("executor: yetkilendirme zaman damgası geçersiz")
	}
	if err := e.nonces.CheckAndRecord(auth.Nonce, auth.IssuedAt+MaxEnvelopeLifetimeSeconds, now); err != nil {
		return "", err
	}
	return e.devices.AddKeyWithOrigin(auth.NewKeyX963, auth.NewLabel, auth.AllowedOrigin)
}

func (e *Executor) signedReject(commandID, deviceKeyID, reason string, now int64) (protocol.SignedResult, protocol.CommandResult, error) {
	res := protocol.CommandResult{
		V:            protocol.Version,
		CommandID:    commandID,
		AgentID:      e.agentID,
		DeviceKeyID:  deviceKeyID,
		Status:       protocol.StatusRejected,
		ExitCode:     -1,
		RejectReason: reason,
		FinishedAt:   now,
	}
	signed, err := e.signResult(res)
	return signed, res, err
}

func (e *Executor) signResult(res protocol.CommandResult) (protocol.SignedResult, error) {
	raw, err := json.Marshal(res)
	if err != nil {
		return protocol.SignedResult{}, fmt.Errorf("executor: sonuç kodlanamadı: %w", err)
	}
	sig, err := crypto.SignASN1(e.signKey, raw)
	if err != nil {
		return protocol.SignedResult{}, err
	}
	return protocol.SignedResult{Result: raw, Signature: sig}, nil
}

type outputBudget struct {
	mu        sync.Mutex
	remaining int
}

type limitedBuffer struct {
	budget    *outputBudget
	buf       bytes.Buffer
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.budget.mu.Lock()
	defer l.budget.mu.Unlock()

	if l.budget.remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > l.budget.remaining {
		l.buf.Write(p[:l.budget.remaining])
		l.budget.remaining = 0
		l.truncated = true
		return len(p), nil
	}
	l.buf.Write(p)
	l.budget.remaining -= len(p)
	return len(p), nil
}

func runOSCommand(ctx context.Context, argv []string, maxOutputBytes int) (ExecOutput, error) {
	start := time.Now()
	// #nosec G204 -- argv yalnızca actions.yaml izin listesi ve doğrulanmış parametrelerden kabuksuz üretilir
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Tüm süreç grubunu sonlandır; sudo altındaki süreçler ayrıca /usr/bin/timeout ile sarılıdır.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	budget := &outputBudget{remaining: maxOutputBytes}
	stdout := &limitedBuffer{budget: budget}
	stderr := &limitedBuffer{budget: budget}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	dur := time.Since(start).Milliseconds()

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	return ExecOutput{
		ExitCode:        exitCode,
		Stdout:          stdout.buf.String(),
		Stderr:          stderr.buf.String(),
		StdoutTruncated: stdout.truncated,
		StderrTruncated: stderr.truncated,
		TimedOut:        errors.Is(ctx.Err(), context.DeadlineExceeded),
		DurationMS:      dur,
	}, err
}
