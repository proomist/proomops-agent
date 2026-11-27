package executor

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/internal/crypto"
	"github.com/proomist/proomops-agent/internal/store"
	"github.com/proomist/proomops-agent/protocol"
)

const testActionsYAML = `
version: 1
actions:
  - id: nginx.reload
    name: Nginx Reload
    argv: ["/usr/bin/systemctl", "reload", "{{service}}"]
    risk: R2
    requires_sudo: true
    allow_watch: true
    timeout_seconds: 30
    parameters:
      - key: service
        label: Service
        rule:
          type: systemd_unit
  - id: server.reboot
    name: Reboot
    argv: ["/sbin/reboot"]
    risk: R3
    requires_sudo: true
    allow_watch: false
    timeout_seconds: 15
`

type testHarness struct {
	agentID     string
	agentSign   *ecdsa.PrivateKey
	devicePriv  *ecdsa.PrivateKey
	deviceKeyID string
	devices     *store.DeviceStore
	nonces      *store.NonceStore
	exec        *Executor
	lastArgv    []string
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	agentSign, err := crypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	devPriv, err := crypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	devX963, err := crypto.PublicKeyX963(&devPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := store.OpenDeviceStore("")
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := devices.AddKey(devX963, "iPhone 17 Pro")
	if err != nil {
		t.Fatal(err)
	}
	actions, err := config.ParseActionsYAML([]byte(testActionsYAML))
	if err != nil {
		t.Fatal(err)
	}
	nonces := store.NewNonceStore(100)
	h := &testHarness{
		agentID:     "agent-uuid-1",
		agentSign:   agentSign,
		devicePriv:  devPriv,
		deviceKeyID: keyID,
		devices:     devices,
		nonces:      nonces,
	}
	ex := New(h.agentID, agentSign, devices, nonces, actions, 4096)
	ex.now = func() int64 { return 1794100010 }
	ex.runner = func(_ context.Context, argv []string, _ int) (ExecOutput, error) {
		h.lastArgv = argv
		return ExecOutput{ExitCode: 0, Stdout: "reloaded\n", DurationMS: 42}, nil
	}
	h.exec = ex
	return h
}

func (h *testHarness) makeSignedCommand(t *testing.T, mutate func(*protocol.CommandEnvelope)) (protocol.SignedCommand, *ecdh.PrivateKey) {
	t.Helper()
	replyPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	env := protocol.CommandEnvelope{
		V:           protocol.Version,
		CommandID:   "cmd-uuid-1",
		AgentID:     h.agentID,
		ActionID:    "nginx.reload",
		Params:      map[string]string{"service": "nginx"},
		Risk:        protocol.RiskR2,
		IssuedAt:    1794100000,
		ExpiresAt:   1794100060,
		Nonce:       nonce,
		DeviceKeyID: h.deviceKeyID,
		Origin:      protocol.OriginWatchOS,
		ReplyKey:    replyPriv.PublicKey().Bytes(),
	}
	if mutate != nil {
		mutate(&env)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.SignASN1(h.devicePriv, raw)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SignedCommand{Envelope: raw, Signature: sig}, replyPriv
}

func TestP15ValidExecutionAndP23Decryption(t *testing.T) {
	h := newTestHarness(t)
	sc, replyPriv := h.makeSignedCommand(t, nil)

	signed, res, err := h.exec.Execute(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != protocol.StatusSucceeded || res.ExitCode != 0 {
		t.Fatalf("beklenmedik durum: %+v", res)
	}
	if len(h.lastArgv) != 10 || h.lastArgv[0] != "/usr/bin/sudo" || h.lastArgv[3] != "/usr/bin/timeout" || h.lastArgv[7] != "/usr/bin/systemctl" || h.lastArgv[9] != "nginx" {
		t.Fatalf("beklenmedik argv: %v", h.lastArgv)
	}
	if res.DeviceKeyID != h.deviceKeyID {
		t.Fatalf("CommandResult.DeviceKeyID=%q, beklenen %q", res.DeviceKeyID, h.deviceKeyID)
	}

	// Ajan sonuç imzası doğrulama
	if !crypto.VerifyASN1(&h.agentSign.PublicKey, signed.Result, signed.Signature) {
		t.Fatal("ajan sonuç imzası doğrulanamadı")
	}

	// HPKE şifre çözme (P-23)
	pt, err := crypto.OpenOutput(replyPriv, "cmd-uuid-1", h.agentID, res.EncryptedOutput)
	if err != nil {
		t.Fatalf("HPKE çözme hatası: %v", err)
	}
	var out protocol.DecryptedOutput
	if err := json.Unmarshal(pt, &out); err != nil {
		t.Fatal(err)
	}
	if out.Stdout != "reloaded\n" || out.DurationMS != 42 || out.V != 1 {
		t.Fatalf("çözülen çıktı beklenmedik: %+v", out)
	}
}

func TestP15SecurityRejections(t *testing.T) {
	t.Run("bad_signature", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, nil)
		sc.Signature[len(sc.Signature)-1] ^= 0xff
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectBadSignature || h.lastArgv != nil {
			t.Fatalf("bozuk imza reddedilmedi: %+v", res)
		}
	})

	t.Run("unauthorized_device", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
			e.DeviceKeyID = "0000000000000000000000000000000000000000000000000000000000000000"
		})
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectUnknownDevice || h.lastArgv != nil {
			t.Fatalf("yetkisiz cihaz reddedilmedi: %+v", res)
		}
	})

	t.Run("expired_envelope", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
			e.IssuedAt = 1794099900
			e.ExpiresAt = 1794099960
		})
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectExpired || h.lastArgv != nil {
			t.Fatalf("süresi dolmuş zarf reddedilmedi: %+v", res)
		}
	})

	t.Run("lifetime_over_60s", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
			e.IssuedAt = 1794100000
			e.ExpiresAt = 1794100061
		})
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectInvalidLifetime || h.lastArgv != nil {
			t.Fatalf("60 sn üstü zarf reddedilmedi: %+v", res)
		}
	})

	t.Run("replayed_nonce", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, nil)
		_, res1, _ := h.exec.Execute(context.Background(), sc)
		if res1.Status != protocol.StatusSucceeded {
			t.Fatalf("ilk çalıştırma başarısız: %+v", res1)
		}
		h.lastArgv = nil
		_, res2, _ := h.exec.Execute(context.Background(), sc)
		if res2.Status != protocol.StatusRejected || res2.RejectReason != RejectReplayNonce || h.lastArgv != nil {
			t.Fatalf("tekrarlanan nonce reddedilmedi: %+v", res2)
		}
	})

	t.Run("unknown_action", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
			e.ActionID = "rm.rf"
		})
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectUnknownAction || h.lastArgv != nil {
			t.Fatalf("izin dışı aksiyon reddedilmedi: %+v", res)
		}
	})

	t.Run("invalid_param_flag_injection", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
			e.Params = map[string]string{"service": "--force"}
		})
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectInvalidParams || h.lastArgv != nil {
			t.Fatalf("bayrak enjeksiyonu reddedilmedi: %+v", res)
		}
	})

	t.Run("watch_origin_denied_for_r3", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
			e.ActionID = "server.reboot"
			e.Params = map[string]string{}
			e.Risk = protocol.RiskR3
			e.Origin = protocol.OriginWatchOS
		})
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectOriginDenied || h.lastArgv != nil {
			t.Fatalf("saatten izinsiz R3 reddedilmedi: %+v", res)
		}
	})

	t.Run("wrong_agent_id", func(t *testing.T) {
		h := newTestHarness(t)
		sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
			e.AgentID = "other-agent"
		})
		_, res, _ := h.exec.Execute(context.Background(), sc)
		if res.Status != protocol.StatusRejected || res.RejectReason != RejectWrongAgent || h.lastArgv != nil {
			t.Fatalf("yanlış agent_id reddedilmedi: %+v", res)
		}
	})
}

func TestValidateParamRules(t *testing.T) {
	min, max := 1, 10
	cases := []struct {
		rule protocol.ActionParameterRule
		ok   string
		bad  string
	}{
		{protocol.ActionParameterRule{Type: protocol.RuleSystemdUnit}, "nginx.service", "-evil"},
		{protocol.ActionParameterRule{Type: protocol.RuleContainerNameOrID}, "web_1", "../bad"},
		{protocol.ActionParameterRule{Type: protocol.RuleAbsoluteFilePath}, "/etc/nginx/nginx.conf", "/etc/../passwd"},
		{protocol.ActionParameterRule{Type: protocol.RuleIntegerRange, Min: &min, Max: &max}, "5", "99"},
		{protocol.ActionParameterRule{Type: protocol.RuleEnumerated, Options: []string{"fast", "full"}}, "fast", "other"},
		{protocol.ActionParameterRule{Type: protocol.RuleIdentifier}, "app_prod-1", "-rf"},
	}
	for _, tc := range cases {
		if err := ValidateParam(tc.rule, tc.ok); err != nil {
			t.Errorf("%s geçerli değer %q reddedildi: %v", tc.rule.Type, tc.ok, err)
		}
		if err := ValidateParam(tc.rule, tc.bad); err == nil {
			t.Errorf("%s geçersiz değer %q kabul edildi", tc.rule.Type, tc.bad)
		}
	}
}

func TestRevokeDeviceAndOriginBinding(t *testing.T) {
	h := newTestHarness(t)

	// Köken kısıtlı cihaz ekle (yalnızca ios)
	iosPriv, err := crypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	iosX963, err := crypto.PublicKeyX963(&iosPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	iosID, err := h.devices.AddKeyWithOrigin(iosX963, "iPhone", protocol.OriginIOS)
	if err != nil {
		t.Fatal(err)
	}

	// WatchOS kökeniyle gelirse reddedilmeli
	h.devicePriv = iosPriv
	h.deviceKeyID = iosID
	sc, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
		e.Origin = protocol.OriginWatchOS
	})
	_, res, _ := h.exec.Execute(context.Background(), sc)
	if res.Status != protocol.StatusRejected || res.RejectReason != RejectOriginDenied {
		t.Fatalf("köken uyumsuzluğu reddedilmedi: %+v", res)
	}

	// Yetkili başka bir cihaz imzasıyla iosID'yi iptal et
	adminPriv, err := crypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	adminX963, err := crypto.PublicKeyX963(&adminPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := h.devices.AddKey(adminX963, "iPad")
	if err != nil {
		t.Fatal(err)
	}

	rev := protocol.DeviceRevocation{
		V:           protocol.Version,
		AgentID:     h.agentID,
		TargetKeyID: iosID,
		IssuerKeyID: adminID,
		IssuedAt:    1794100010,
		Nonce:       []byte("1234567890abcdef"),
	}
	revBytes, _ := json.Marshal(rev)
	revSig, _ := crypto.SignASN1(adminPriv, revBytes)
	target, err := h.exec.RevokeDevice(protocol.SignedDeviceRevocation{
		Revocation: revBytes,
		Signature:  revSig,
	})
	if err != nil || target != iosID {
		t.Fatalf("cihaz iptali başarısız: %v", err)
	}

	// İptal edilen cihaz artık komut çalıştıramamalı
	sc2, _ := h.makeSignedCommand(t, func(e *protocol.CommandEnvelope) {
		e.Origin = protocol.OriginIOS
	})
	_, res2, _ := h.exec.Execute(context.Background(), sc2)
	if res2.Status != protocol.StatusRejected || res2.RejectReason != RejectRevokedDevice {
		t.Fatalf("iptal edilen cihaz kabul edildi: %+v", res2)
	}
}

func TestSharedOutputBudget(t *testing.T) {
	b := &outputBudget{remaining: 10}
	out := &limitedBuffer{budget: b}
	errBuf := &limitedBuffer{budget: b}

	_, _ = out.Write([]byte("123456"))
	_, _ = errBuf.Write([]byte("abcdef"))
	if out.buf.Len()+errBuf.buf.Len() != 10 {
		t.Fatalf("toplam çıktı %d, beklenen 10", out.buf.Len()+errBuf.buf.Len())
	}
	if out.truncated || !errBuf.truncated {
		t.Fatalf("kesilme bayrakları hatalı: out=%v err=%v", out.truncated, errBuf.truncated)
	}
}

func TestAuthorizeDeviceAndWriteAllowedRootFile(t *testing.T) {
	h := newTestHarness(t)

	// Yetkili cihaz imzasıyla yeni cihaz ekleme (M4-AJN-08)
	newPriv, _ := crypto.GenerateP256()
	newX963, _ := crypto.PublicKeyX963(&newPriv.PublicKey)
	authPayload := protocol.DeviceAuthorization{
		V:             protocol.Version,
		AgentID:       h.agentID,
		NewKeyX963:    newX963,
		NewLabel:      "Yeni iPad",
		AllowedOrigin: protocol.OriginIPadOS,
		IssuerKeyID:   h.deviceKeyID,
		IssuedAt:      1794100010,
		Nonce:         []byte("abcdef0123456789"),
	}
	rawAuth, _ := json.Marshal(authPayload)
	sigAuth, _ := crypto.SignASN1(h.devicePriv, rawAuth)
	newID, err := h.exec.AuthorizeDevice(protocol.SignedDeviceAuthorization{
		Authorization: rawAuth,
		Signature:     sigAuth,
	})
	if err != nil {
		t.Fatalf("AuthorizeDevice başarısız: %v", err)
	}
	if _, err := h.devices.Lookup(newID); err != nil {
		t.Fatalf("yeni cihaz bulunamadı: %v", err)
	}

	// İzinli root dosya yazma (M4-AJN-19)
	dir := t.TempDir()
	allowed := filepath.Join(dir, "nginx.conf")
	forbidden := filepath.Join(dir, "shadow")
	if err := WriteAllowedRootFile([]string{allowed}, allowed, []byte("server {}\n"), 0o644); err != nil {
		t.Fatalf("izinli dosya yazılamadı: %v", err)
	}
	// #nosec G304 -- test içi geçici dosya yolu
	got, err := os.ReadFile(allowed)
	if err != nil || string(got) != "server {}\n" {
		t.Fatalf("yazılan içerik uyuşmadı: %q %v", got, err)
	}
	if err := WriteAllowedRootFile([]string{allowed}, forbidden, []byte("x"), 0o600); err == nil {
		t.Fatal("izinli listede olmayan dosyaya yazıldı")
	}
}
