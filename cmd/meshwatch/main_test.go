package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"meshwatch/internal/config"
	mwcrypto "meshwatch/internal/crypto"
	"meshwatch/internal/notify"
	"meshwatch/internal/probes"
)

func TestCmdKeygen(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := runCLI([]string{"keygen"}, &out, &errBuf); err != nil {
		t.Fatalf("runCLI(keygen) error = %v", err)
	}

	text := out.String()
	extract := func(key string) string {
		re := regexp.MustCompile(key + `:\s+"([0-9a-f]+)"`)
		m := re.FindStringSubmatch(text)
		if len(m) != 2 {
			t.Fatalf("missing %s in keygen output:\n%s", key, text)
		}
		return m[1]
	}

	priv := extract("private_key_hex")
	pub := extract("pubkey_hex")
	psk := extract("group_psk_hex")
	tag := extract("topic_tag")

	derivedPub, err := nostr.GetPublicKey(priv)
	if err != nil {
		t.Fatalf("invalid private key: %v", err)
	}
	if derivedPub != pub {
		t.Fatalf("derived pubkey %q != printed %q", derivedPub, pub)
	}
	c, err := mwcrypto.NewCipherFromString(psk)
	if err != nil {
		t.Fatalf("invalid PSK: %v", err)
	}
	if c.TopicTag() != tag {
		t.Fatalf("derived topic tag %q != printed %q", c.TopicTag(), tag)
	}
}

func TestCmdTestNotify(t *testing.T) {
	var ntfyHits atomic.Int32
	var photonHits atomic.Int32

	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ntfyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	photonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["recipient"] != "+33600000000" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		photonHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer photonSrv.Close()

	priv, _, _ := mwcrypto.GenerateNostrKeypair()
	psk, _ := mwcrypto.GeneratePSK()
	cfgYAML := fmt.Sprintf(`
node:
  name: "homelab-test"
  private_key_hex: "%s"
  group_psk_hex: "%s"
nostr:
  relays: ["wss://nos.lol"]
notifications:
  ntfy:
    enabled: true
    url: "%s/test-topic"
  photon_imessage:
    enabled: true
    url: "%s/send"
    token: "secret"
    recipient: "+33600000000"
`, priv, psk, ntfySrv.URL, photonSrv.URL)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var out, errBuf bytes.Buffer
	if err := runCLI([]string{"test-notify", "--config", cfgPath}, &out, &errBuf); err != nil {
		t.Fatalf("runCLI(test-notify) error = %v\nstdout:\n%s", err, out.String())
	}
	if ntfyHits.Load() != 1 || photonHits.Load() != 1 {
		t.Fatalf("expected 1 hit each, got ntfy=%d photon=%d", ntfyHits.Load(), photonHits.Load())
	}
	if !strings.Contains(out.String(), `Testing notifier "ntfy"... OK`) ||
		!strings.Contains(out.String(), `Testing notifier "photon_imessage"... OK`) {
		t.Fatalf("unexpected stdout:\n%s", out.String())
	}
}

func TestAgentManagerSetupAndHotReload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var logBuf bytes.Buffer
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	mgr := newAgentManager(ctx, cfgPath, &logBuf)
	defer mgr.Stop()

	mgr.setSetupMode("", "missing config")
	if st := mgr.Status(); st.Mode != "setup" {
		t.Fatalf("expected setup mode, got %q", st.Mode)
	}

	priv, _, _ := mwcrypto.GenerateNostrKeypair()
	psk, _ := mwcrypto.GeneratePSK()
	makeCfg := func(name string) ([]byte, *config.Config) {
		raw := []byte(fmt.Sprintf(`
node:
  name: "%s"
  private_key_hex: "%s"
  group_psk_hex: "%s"
nostr:
  relays: ["ws://127.0.0.1:1"]
`, name, priv, psk))
		parsed, err := config.Parse(raw)
		if err != nil {
			t.Fatalf("Parse(%s): %v", name, err)
		}
		return raw, parsed
	}

	raw1, cfg1 := makeCfg("node-v1")
	if err := mgr.ApplyConfig(ctx, raw1, cfg1); err != nil {
		t.Fatalf("ApplyConfig v1: %v", err)
	}
	if st := mgr.Status(); st.Mode != "running" || st.NodeName != "node-v1" {
		t.Fatalf("unexpected v1 status: %+v", st)
	}

	raw2, cfg2 := makeCfg("node-v2")
	if err := mgr.ApplyConfig(ctx, raw2, cfg2); err != nil {
		t.Fatalf("ApplyConfig v2 hot-reload: %v", err)
	}
	if st := mgr.Status(); st.Mode != "running" || st.NodeName != "node-v2" {
		t.Fatalf("unexpected v2 status after hot-reload: %+v", st)
	}
}

type stubLocalNotifier struct {
	mu     sync.Mutex
	sent   []notify.Alert
	errSeq []error
}

func (n *stubLocalNotifier) Name() string { return "stub" }

func (n *stubLocalNotifier) Send(_ context.Context, alert notify.Alert) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.errSeq) > 0 {
		err := n.errSeq[0]
		n.errSeq = n.errSeq[1:]
		if err != nil {
			return err
		}
	}
	n.sent = append(n.sent, alert)
	return nil
}

func (n *stubLocalNotifier) alerts() []notify.Alert {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]notify.Alert, len(n.sent))
	copy(out, n.sent)
	return out
}

func TestLocalAlertDispatcher(t *testing.T) {
	now := time.Unix(1795900000, 0).UTC()
	notifier := &stubLocalNotifier{
		errSeq: []error{errors.New("transient error"), nil},
	}
	d := newLocalAlertDispatcher("homelab", "abcdef", notifier, nil, 3*time.Minute)
	d.now = func() time.Time { return now }

	okPrev := probes.ProbeResult{ID: "syno-43", Kind: "synology", OK: true, Summary: "50C"}
	downCurr := probes.ProbeResult{ID: "syno-43", Kind: "synology", OK: false, Summary: "Temp 57°C > 55°C"}

	// 1. Failed delivery must not lock out immediate retry on next failure transition.
	d.HandleStateChange(context.Background(), probes.ProbeResult{}, false, downCurr)
	if len(notifier.alerts()) != 0 {
		t.Fatalf("expected 0 delivered alerts on initial send error")
	}

	// 2. Subsequent DOWN sends immediately because failed send rolled back cooldown timestamp.
	now = now.Add(5 * time.Second)
	d.HandleStateChange(context.Background(), okPrev, true, downCurr)
	got := notifier.alerts()
	if len(got) != 1 || got[0].State != notify.StateDown || got[0].ProbeID != "syno-43" || !strings.Contains(got[0].Summary, "57°C") {
		t.Fatalf("expected DOWN alert, got %+v", got)
	}

	// 3. Recovery fires RESOLVED immediately even within DOWN cooldown.
	now = now.Add(30 * time.Second)
	d.HandleStateChange(context.Background(), downCurr, true, okPrev)
	got = notifier.alerts()
	if len(got) != 2 || got[1].State != notify.StateResolved {
		t.Fatalf("expected immediate RESOLVED alert, got %+v", got)
	}

	// 4. Flapping DOWN within 3m cooldown is suppressed.
	now = now.Add(20 * time.Second)
	d.HandleStateChange(context.Background(), okPrev, true, downCurr)
	if len(notifier.alerts()) != 2 {
		t.Fatalf("expected DOWN inside 3m cooldown to be suppressed, got %+v", notifier.alerts())
	}

	// 5. Repeat DOWN after cooldown expires fires again.
	now = now.Add(4 * time.Minute)
	d.HandleStateChange(context.Background(), okPrev, true, downCurr)
	got = notifier.alerts()
	if len(got) != 3 || got[2].State != notify.StateDown {
		t.Fatalf("expected post-cooldown DOWN alert, got %+v", got)
	}
}
