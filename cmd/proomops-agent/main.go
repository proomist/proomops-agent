// Komut proomops-agent, kullanıcının sunucusunda çalışan isteğe bağlı
// Proomops ajanıdır (08 §7).
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/internal/crypto"
	"github.com/proomist/proomops-agent/internal/enroll"
	"github.com/proomist/proomops-agent/internal/executor"
	"github.com/proomist/proomops-agent/internal/metrics"
	"github.com/proomist/proomops-agent/internal/store"
	"github.com/proomist/proomops-agent/internal/sudoers"
	"github.com/proomist/proomops-agent/internal/transport"
	"github.com/proomist/proomops-agent/protocol"
)

// version, sürüm hattında -ldflags "-X main.version=..." ile verilir.
var version = "dev"

const usage = `Kullanım: proomops-agent <komut>

Komutlar:
  run                           Ajanı çalıştırır (SIGINT/SIGTERM ile durur)
  enroll [<token> | --stdin]    Tek kullanımlık token ile Cloud'a kaydolur
  devices authorize <anahtar>   Base64/hex x963 K-YETKİ anahtarını yetkilendirir
  devices list                  Yetkili cihazları listeler
  devices revoke <parmak-izi>   Yetkili cihazı iptal eder
  sudoers                       actions.yaml için kısıtlı sudoers kurallarını basar
  uninstall                     Yerel ajan durum dosyalarını temizler
  version                       Sürüm ve protokol sürümünü yazdırır
  help                          Bu yardımı gösterir
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	cfg := config.FromEnv()

	switch args[0] {
	case "run":
		log := newLogger(stdout)
		if err := runAgent(ctx, cfg, log); err != nil {
			log.Error("ajan hatayla durdu", "err", err)
			return 1
		}
		return 0

	case "enroll":
		var token string
		if len(args) >= 2 && args[1] != "--stdin" {
			token = args[1]
		} else {
			b, err := io.ReadAll(io.LimitReader(stdin, 4096))
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "token okunamadı: %v\n", err)
				return 1
			}
			token = strings.TrimSpace(string(b))
		}
		res, err := enroll.Run(ctx, cfg, token, version, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "kayıt başarısız: %v\n", err)
			return 1
		}
		// Günlük politikası (11 §6): token yazdırılmaz; yalnızca agent_id ve parmak izi.
		_, _ = fmt.Fprintf(stdout, "kayıt başarılı: agent_id=%s cert_sha256=%s\n", res.AgentID, res.CertFingerprint)
		return 0

	case "devices":
		return runDevices(cfg, args[1:], stdout, stderr)

	case "sudoers":
		actions, err := config.LoadActions(cfg.ActionsFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "actions.yaml okunamadı: %v\n", err)
			return 1
		}
		out, err := sudoers.Generate("proomops-agent", actions)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "sudoers üretilemedi: %v\n", err)
			return 1
		}
		if len(args) >= 2 && args[1] == "--verify" {
			if err := sudoers.ValidateWithVisudo(ctx, out); err != nil {
				_, _ = fmt.Fprintf(stderr, "%v\n", err)
				return 1
			}
		}
		_, _ = fmt.Fprint(stdout, out)
		return 0

	case "uninstall":
		if err := os.RemoveAll(cfg.StateDir); err != nil {
			_, _ = fmt.Fprintf(stderr, "durum dizini silinemedi: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "yerel ajan verileri silindi")
		return 0

	case "version":
		_, _ = fmt.Fprintf(stdout, "proomops-agent %s (protokol v%d, %s/%s)\n",
			version, protocol.Version, runtime.GOOS, runtime.GOARCH)
		return 0

	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "bilinmeyen komut: %q\n\n%s", args[0], usage)
		return 2
	}
}

func runDevices(cfg config.AgentConfig, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	ds, err := store.OpenDeviceStore(cfg.DevicesPath())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cihaz deposu açılamadı: %v\n", err)
		return 1
	}

	switch args[0] {
	case "authorize":
		if len(args) < 2 {
			_, _ = fmt.Fprintln(stderr, "kullanım: proomops-agent devices authorize <base64-veya-hex-x963>")
			return 2
		}
		rawKey, err := decodePublicKeyArg(args[1])
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "geçersiz açık anahtar: %v\n", err)
			return 1
		}
		label := ""
		if len(args) >= 4 && args[2] == "--label" {
			label = args[3]
		}
		keyID, err := ds.AddKey(rawKey, label)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "cihaz eklenemedi: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "yetkilendirildi: device_key_id=%s\n", keyID)
		return 0

	case "list":
		for _, d := range ds.List() {
			state := "active"
			if d.RevokedAt != 0 {
				state = "revoked"
			}
			_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\n", d.KeyID, state, d.Label)
		}
		return 0

	case "revoke":
		if len(args) < 2 {
			_, _ = fmt.Fprintln(stderr, "kullanım: proomops-agent devices revoke <device_key_id>")
			return 2
		}
		if err := ds.Revoke(args[1]); err != nil {
			_, _ = fmt.Fprintf(stderr, "iptal başarısız: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "iptal edildi: device_key_id=%s\n", args[1])
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "bilinmeyen alt komut: %q\n", args[0])
		return 2
	}
}

func decodePublicKeyArg(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) == protocol.HPKEPublicKeySize*2 {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return nil, errors.New("anahtar 65 bayt hex veya base64 olmalı")
}

// newLogger, journald'a gidecek JSON satırları üretir (11 §6). Zaman alanı
// Cloud ile aynı biçimde "ts" adını taşır.
func newLogger(w io.Writer) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				a.Key = "ts"
			}
			return a
		},
	})
	return slog.New(h).With("svc", "agent", "version", version)
}

func runAgent(ctx context.Context, cfg config.AgentConfig, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	agentIDBytes, err := os.ReadFile(cfg.AgentIDPath())
	if err != nil {
		return fmt.Errorf("agent_id okunamadı (önce 'proomops-agent enroll' çalıştırın): %w", err)
	}
	agentID := strings.TrimSpace(string(agentIDBytes))
	if agentID == "" {
		return errors.New("agent_id dosyası boş")
	}

	signKey, err := crypto.LoadOrCreateSigningKey(cfg.SigningKeyPath())
	if err != nil {
		return err
	}
	devices, err := store.OpenDeviceStore(cfg.DevicesPath())
	if err != nil {
		return err
	}
	actions, err := config.LoadActions(cfg.ActionsFile)
	if err != nil {
		return err
	}
	nonces, err := store.OpenNonceStore(cfg.NoncesPath(), store.DefaultMaxNonces)
	if err != nil {
		return err
	}
	exec := executor.New(agentID, signKey, devices, nonces, actions, cfg.MaxOutputBytes)
	collector := metrics.NewCollector()

	client, err := transport.NewClient(cfg, agentID, version, signKey, actions, exec, collector, log)
	if err != nil {
		return err
	}

	log.Info("ajan başladı", "protocol", protocol.Version, "agent_id", agentID)
	err = client.Run(ctx)
	log.Info("ajan durduruluyor")
	return err
}
