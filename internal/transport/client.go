// Package transport, ajanın Proomops Cloud'a açtığı dışa doğru, kalıcı
// mTLS + WebSocket (/agent/v1/stream) bağlantısını yönetir (M4-AJN-02).
package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/internal/crypto"
	"github.com/proomist/proomops-agent/internal/executor"
	"github.com/proomist/proomops-agent/internal/metrics"
	"github.com/proomist/proomops-agent/protocol"
)

const (
	initialBackoff        = 1 * time.Second
	maxBackoff            = 60 * time.Second
	maxFrameBytes         = 2 << 20 // 2 MiB
	maxConcurrentCommands = 4
)

// Client, mTLS WebSocket akış istemcisidir.
type Client struct {
	cfg       config.AgentConfig
	agentID   string
	version   string
	signKey   *ecdsa.PrivateKey
	actions   *config.ActionSet
	exec      *executor.Executor
	collector *metrics.Collector
	tlsCfg    *tls.Config
	log       *slog.Logger
}

// NewClient, mTLS sertifika ve özel anahtarını yükleyip akış istemcisini hazırlar.
func NewClient(
	cfg config.AgentConfig,
	agentID, version string,
	signKey *ecdsa.PrivateKey,
	actions *config.ActionSet,
	exec *executor.Executor,
	collector *metrics.Collector,
	log *slog.Logger,
) (*Client, error) {
	cert, err := tls.LoadX509KeyPair(cfg.MTLSCertPath(), cfg.MTLSKeyPath())
	if err != nil {
		return nil, fmt.Errorf("transport: mTLS sertifika/anahtar yüklenemedi: %w", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if caPEM, err := os.ReadFile(cfg.CACertPath()); err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caPEM) {
			tlsCfg.RootCAs = pool
		}
	}
	return &Client{
		cfg:       cfg,
		agentID:   agentID,
		version:   version,
		signKey:   signKey,
		actions:   actions,
		exec:      exec,
		collector: collector,
		tlsCfg:    tlsCfg,
		log:       log,
	}, nil
}

// StreamURL, CloudBaseURL'den wss://.../agent/v1/stream adresini türetir.
func StreamURL(cloudBaseURL string) (string, error) {
	u, err := url.Parse(strings.TrimRight(cloudBaseURL, "/"))
	if err != nil {
		return "", fmt.Errorf("transport: geçersiz Cloud URL: %w", err)
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
	default:
		return "", fmt.Errorf("transport: desteklenmeyen şema %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + protocol.StreamPath
	return u.String(), nil
}

// Run, ctx iptal edilene kadar Cloud'a bağlanır; kopmalarda üstel geri çekilmeyle yeniden bağlanır.
func (c *Client) Run(ctx context.Context) error {
	wsURL, err := StreamURL(c.cfg.CloudBaseURL)
	if err != nil {
		return err
	}

	backoff := initialBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}
		established, err := c.connectAndServe(ctx, wsURL)
		if ctx.Err() != nil {
			return nil
		}
		if established {
			backoff = initialBackoff
		}
		c.log.Warn("Cloud bağlantısı kesildi, yeniden bağlanılacak", "backoff_s", backoff.Seconds(), "err", err)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) connectAndServe(ctx context.Context, wsURL string) (bool, error) {
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: c.tlsCfg,
		},
	}
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient: httpClient,
	})
	cancel()
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(maxFrameBytes)

	c.log.Info("Cloud akışına bağlanıldı", "agent_id", c.agentID)

	// 1. Hello çerçevesi
	if err := c.writeFrameConn(ctx, conn, protocol.TypeHello, "", protocol.Hello{
		AgentID:      c.agentID,
		AgentVersion: c.version,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
	}); err != nil {
		return false, err
	}

	// 2. İmzalı yerel aksiyon izin listesi
	if err := c.sendSignedActions(ctx, conn); err != nil {
		return false, err
	}

	// El sıkışma ve ilk kayıt çerçeveleri başarılı: oturum kuruldu.
	// 3. Periyodik heartbeat ve metrik göndericisi
	errCh := make(chan error, 2)
	loopCtx, stopLoops := context.WithCancel(ctx)
	defer stopLoops()

	go func() {
		errCh <- c.readLoop(loopCtx, conn)
	}()
	go func() {
		errCh <- c.writeLoop(loopCtx, conn)
	}()

	err = <-errCh
	stopLoops()
	_ = conn.Close(websocket.StatusNormalClosure, "kapanıyor")
	return true, err
}

func (c *Client) sendSignedActions(ctx context.Context, conn *websocket.Conn) error {
	if c.actions == nil {
		return nil
	}
	list := protocol.ActionList{
		V:         protocol.Version,
		AgentID:   c.agentID,
		UpdatedAt: time.Now().Unix(),
		Actions:   c.actions.ToDescriptors(),
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	sig, err := crypto.SignASN1(c.signKey, raw)
	if err != nil {
		return err
	}
	return c.writeFrameConn(ctx, conn, protocol.TypeActions, "", protocol.SignedActions{
		Actions:   raw,
		Signature: sig,
	})
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	sem := make(chan struct{}, maxConcurrentCommands)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var f protocol.Frame
		if err := json.Unmarshal(data, &f); err != nil {
			c.log.Warn("geçersiz çerçeve alındı", "err", err)
			continue
		}
		if err := f.Validate(); err != nil {
			c.log.Warn("çerçeve sürüm/tür hatası", "err", err)
			continue
		}
		switch f.Type {
		case protocol.TypeCommand:
			var sc protocol.SignedCommand
			if err := f.Decode(&sc); err != nil {
				c.log.Warn("komut zarfı çözülemedi", "err", err)
				continue
			}
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				go func(frameID string, cmd protocol.SignedCommand) {
					defer func() {
						<-sem
						wg.Done()
					}()
					c.handleCommand(ctx, conn, frameID, cmd)
				}(f.ID, sc)
			case <-ctx.Done():
				return ctx.Err()
			}
		case protocol.TypeDeviceAuth:
			var sda protocol.SignedDeviceAuthorization
			if err := f.Decode(&sda); err != nil {
				c.log.Warn("cihaz yetkilendirme yükü çözülemedi", "err", err)
				continue
			}
			if newID, err := c.exec.AuthorizeDevice(sda); err != nil {
				c.log.Warn("cihaz yetkilendirmesi reddedildi", "err", err)
			} else {
				c.log.Info("yeni cihaz yetkilendirildi", "device_key_id", newID)
			}
		case protocol.TypeDeviceRevoke:
			var sdr protocol.SignedDeviceRevocation
			if err := f.Decode(&sdr); err != nil {
				c.log.Warn("cihaz iptal yükü çözülemedi", "err", err)
				continue
			}
			if targetID, err := c.exec.RevokeDevice(sdr); err != nil {
				c.log.Warn("cihaz iptali reddedildi", "err", err)
			} else {
				c.log.Info("cihaz uzaktan iptal edildi", "device_key_id", targetID)
			}
		}
	}
}

func (c *Client) handleCommand(ctx context.Context, conn *websocket.Conn, frameID string, sc protocol.SignedCommand) {
	signed, res, err := c.exec.Execute(ctx, sc)
	if err != nil {
		c.log.Error("komut yürütme iç hatası", "command_id", res.CommandID, "err", err)
		return
	}
	// Günlük Politikası (11 §6): yalnızca durum, command_id, ret nedeni, çıkış kodu; çıktı/imza asla yazılmaz.
	c.log.Info("komut işlendi",
		"command_id", res.CommandID,
		"status", res.Status,
		"exit_code", res.ExitCode,
		"reject_reason", res.RejectReason,
	)
	if err := c.writeFrameConn(ctx, conn, protocol.TypeCommandResult, frameID, signed); err != nil {
		c.log.Warn("komut sonucu gönderilemedi", "command_id", res.CommandID, "err", err)
	}
}

func (c *Client) writeLoop(ctx context.Context, conn *websocket.Conn) error {
	hbTicker := time.NewTicker(c.cfg.HeartbeatInterval)
	defer hbTicker.Stop()
	mTicker := time.NewTicker(c.cfg.MetricsInterval)
	defer mTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-hbTicker.C:
			if err := c.writeFrameConn(ctx, conn, protocol.TypeHeartbeat, "", protocol.Heartbeat{
				SentAt: time.Now().Unix(),
			}); err != nil {
				return err
			}
		case <-mTicker.C:
			m := c.collector.Collect(ctx)
			if err := c.writeFrameConn(ctx, conn, protocol.TypeMetrics, "", m); err != nil {
				return err
			}
		}
	}
}

func (c *Client) writeFrameConn(ctx context.Context, conn *websocket.Conn, t protocol.MessageType, id string, payload any) error {
	f, err := protocol.NewFrame(t, id, payload)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return conn.Write(wctx, websocket.MessageText, raw)
}
