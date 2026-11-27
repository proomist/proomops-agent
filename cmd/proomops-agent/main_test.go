package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/proomist/proomops-agent/internal/crypto"
)

func TestRunUsageAndVersion(t *testing.T) {
	var in, out, errb bytes.Buffer
	if code := run(context.Background(), nil, &in, &out, &errb); code != 2 {
		t.Errorf("argümansız çıkış kodu %d, beklenen 2", code)
	}
	if code := run(context.Background(), []string{"nope"}, &in, &out, &errb); code != 2 {
		t.Errorf("bilinmeyen komut çıkış kodu %d, beklenen 2", code)
	}
	out.Reset()
	if code := run(context.Background(), []string{"version"}, &in, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "protokol v1") {
		t.Errorf("version: kod %d, çıktı %q", code, out.String())
	}
}

func TestDevicesAuthorizeListRevokeCLI(t *testing.T) {
	t.Setenv("PROOMOPS_STATE_DIR", t.TempDir())

	priv, err := crypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	x963, err := crypto.PublicKeyX963(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(x963)
	keyID := crypto.DeviceKeyID(x963)

	var in, out, errb bytes.Buffer
	if code := run(context.Background(), []string{"devices", "authorize", b64, "--label", "iPhone"}, &in, &out, &errb); code != 0 {
		t.Fatalf("authorize başarısız (%d): %s", code, errb.String())
	}
	if !strings.Contains(out.String(), keyID) {
		t.Fatalf("çıktıda keyID yok: %q", out.String())
	}

	out.Reset()
	if code := run(context.Background(), []string{"devices", "list"}, &in, &out, &errb); code != 0 || !strings.Contains(out.String(), "active") {
		t.Fatalf("list başarısız (%d): %s / %s", code, out.String(), errb.String())
	}

	out.Reset()
	if code := run(context.Background(), []string{"devices", "revoke", keyID}, &in, &out, &errb); code != 0 || !strings.Contains(out.String(), "iptal edildi") {
		t.Fatalf("revoke başarısız (%d): %s / %s", code, out.String(), errb.String())
	}
}
