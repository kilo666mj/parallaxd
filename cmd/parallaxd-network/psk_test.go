package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kilo666mj/parallaxd/internal/wgnet"
)

func TestAutomationReconcileWithPresharedKeys(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	var out, errOut bytes.Buffer
	if err := run([]string{"key-init", "--state", state}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	peer, err := wgnet.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	pskFile := filepath.Join(dir, "probe-a.psk")
	if err := os.WriteFile(pskFile, []byte(psk+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	topology := filepath.Join(dir, "topology.json")
	write := func(mode string) {
		t.Helper()
		extra, file := "", ""
		if mode != "" {
			extra = `"preshared_keys":"` + mode + `",`
			file = `,"preshared_key_file":"` + pskFile + `"`
		}
		raw := `{"version":1,"name":"coordinator","role":"hub","interface":"wg-parallaxd","address":"10.77.0.1/32","overlay":"10.77.0.0/24","endpoint":"hub.example:51821","listen_port":51821,` +
			extra + `"peers":[{"name":"probe-a","address":"10.77.0.10","public_key":"` + peer.PublicKey + `","allowed_ips":["10.77.0.10/32"]` + file + `}]}`
		if err := os.WriteFile(topology, []byte(raw), 0644); err != nil {
			t.Fatal(err)
		}
	}
	reconcileOutput := func(want string) {
		t.Helper()
		out.Reset()
		if err := run([]string{"reconcile", "--state", state, "--topology", topology}, &out, &errOut); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Fatalf("reconcile output = %q, want %q", out.String(), want)
		}
	}
	rendered := func() string {
		t.Helper()
		output := filepath.Join(dir, "wg.conf")
		if err := run([]string{"render", "--state", state, "--output", output}, &out, &errOut); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	write("")
	reconcileOutput("{\"changed\":true,\"interface\":\"wg-parallaxd\"}\n")
	plain := rendered()
	write("staged")
	reconcileOutput("{\"changed\":false,\"interface\":\"wg-parallaxd\",\"preshared_keys\":\"staged\",\"preshared_key_peers\":1}\n")
	write("active")
	reconcileOutput("{\"changed\":true,\"interface\":\"wg-parallaxd\",\"preshared_keys\":\"active\",\"preshared_key_peers\":1}\n")
	active := rendered()
	if !strings.Contains(active, "PresharedKey = "+psk+"\n") || !wgnet.PresharedKeyOnlyChange(plain, active) {
		t.Fatalf("active config lacks the preshared key:\n%s", active)
	}
	info, err := os.Stat(filepath.Join(state, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("state mode = %o, want 600", info.Mode().Perm())
	}
	write("")
	reconcileOutput("{\"changed\":true,\"interface\":\"wg-parallaxd\"}\n")
	if rendered() != plain {
		t.Fatal("removing preshared keys did not restore the original configuration")
	}

	// A malformed key fails reconcile without echoing the file.
	if err := os.WriteFile(pskFile, []byte("aGVsbG8tc2VjcmV0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	write("active")
	err = run([]string{"reconcile", "--state", state, "--topology", topology}, &out, &errOut)
	if err == nil || strings.Contains(err.Error(), "aGVsbG8tc2VjcmV0") {
		t.Fatalf("malformed preshared key: %v", err)
	}
	for _, text := range []string{out.String(), errOut.String()} {
		if strings.Contains(text, psk) || strings.Contains(text, "aGVsbG8tc2VjcmV0") {
			t.Fatal("command output contained preshared key material")
		}
	}
}

func TestRunToolRedactsSecretsFromErrors(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"Key is not the correct length or format: \\`$1'\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "fake-wg"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	_, err := runTool([]string{"", secret}, "fake-wg", secret)
	if err == nil {
		t.Fatal("failing tool reported success")
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("tool error not redacted: %v", err)
	}
}
