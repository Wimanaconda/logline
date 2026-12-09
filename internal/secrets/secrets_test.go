// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSealAndOpen(t *testing.T) {
	k := Generate()
	sealed, err := k.Seal(PurposeHECToken, "tok-123")
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(sealed) || strings.Contains(sealed, "tok-123") {
		t.Fatalf("sealed value %q", sealed)
	}
	again, _ := k.Seal(PurposeHECToken, "tok-123")
	if again == sealed {
		t.Fatal("two seals of one value must differ (a fresh nonce each time)")
	}
	if resealed, _ := k.Seal(PurposeHECToken, sealed); resealed != sealed {
		t.Fatal("a sealed value must not be sealed again")
	}
	got, err := k.Open(PurposeHECToken, sealed)
	if err != nil || got != "tok-123" {
		t.Fatalf("open: %q, %v", got, err)
	}
	if got, err := k.Open(PurposeHECToken, "plain"); err != nil || got != "plain" {
		t.Fatalf("a clear value must open as itself: %q, %v", got, err)
	}
	if _, err := k.Open(PurposeSSOBind, sealed); err == nil {
		t.Fatal("another purpose must not open the value")
	}
	if _, err := Generate().Open(PurposeHECToken, sealed); err == nil {
		t.Fatal("another key must not open the value")
	}
	if _, err := k.Open(PurposeHECToken, sealed[:len(sealed)-2]+"zz"); err == nil {
		t.Fatal("an altered value must not open")
	}
	if _, err := k.Open(PurposeHECToken, Prefix+"!!"); err == nil {
		t.Fatal("bad base64 must be refused")
	}
	if s, err := k.Seal(PurposeHECToken, ""); err != nil || s != "" {
		t.Fatalf("an empty value stays empty: %q, %v", s, err)
	}
}

func TestNoKey(t *testing.T) {
	var none Key
	if s, err := none.Seal(PurposeHECToken, "tok"); err != nil || s != "tok" {
		t.Fatalf("without a key Seal keeps the value: %q, %v", s, err)
	}
	if got, err := none.Open(PurposeHECToken, "tok"); err != nil || got != "tok" {
		t.Fatalf("without a key a clear value opens as itself: %q, %v", got, err)
	}
	sealed, _ := Generate().Seal(PurposeHECToken, "tok")
	if _, err := none.Open(PurposeHECToken, sealed); !errors.Is(err, ErrNoKey) {
		t.Fatalf("without a key a sealed value is ErrNoKey, got %v", err)
	}
}

func TestEncodeParseLoad(t *testing.T) {
	k := Generate()
	back, err := Parse(Encode(k))
	if err != nil || string(back) != string(k) {
		t.Fatalf("parse(encode): %v", err)
	}
	if _, err := Parse("abc"); err == nil {
		t.Fatal("odd hex must be refused")
	}
	if _, err := Parse("00112233"); err == nil {
		t.Fatal("a short key must be refused")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, []byte(Encode(k)), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || string(loaded) != string(k) {
		t.Fatalf("load: %v", err)
	}
	if runtime.GOOS != "windows" {
		os.Chmod(path, 0o644)
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "readable by everyone") {
			t.Fatalf("a world-readable key must be refused, got %v", err)
		}
		os.Chmod(path, 0o440)
		if _, err := Load(path); err != nil {
			t.Fatalf("a group-readable key is fine: %v", err)
		}
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv(EnvVar, "")
	if k, from, err := Find(filepath.Join(dir, "missing")); k != nil || from != "" || err != nil {
		t.Fatalf("nothing to find: %v %q %v", k, from, err)
	}
	k := Generate()
	etc := filepath.Join(dir, FileName)
	os.WriteFile(etc, []byte(Encode(k)), 0o600)
	if got, from, err := Find(etc); err != nil || from != etc || string(got) != string(k) {
		t.Fatalf("find by path: %q %v", from, err)
	}
	// The credentials directory wins over the file given.
	cred := filepath.Join(dir, "cred")
	os.Mkdir(cred, 0o700)
	k2 := Generate()
	os.WriteFile(filepath.Join(cred, FileName), []byte(Encode(k2)), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", cred)
	if got, from, _ := Find(etc); from != filepath.Join(cred, FileName) || string(got) != string(k2) {
		t.Fatalf("credentials directory must win: %q", from)
	}
	// A present but unusable key is an error, not "none".
	bad := filepath.Join(dir, "bad.key")
	os.WriteFile(bad, []byte("not hex\n"), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv(EnvVar, bad)
	if _, _, err := Find(etc); err == nil {
		t.Fatal("a bad key file must be an error")
	}
}

func TestOpenURLAndRevealEnv(t *testing.T) {
	k := Generate()
	pw, _ := k.Seal(PurposeClickHouse, "p:w/d")
	dsn := "http://logline:" + strings.ReplaceAll(pw, ":", "%3A") + "@127.0.0.1:8123"
	plain, err := k.OpenURL(dsn)
	if err != nil || plain != "http://logline:p%3Aw%2Fd@127.0.0.1:8123" {
		t.Fatalf("open url: %q, %v", plain, err)
	}
	if same, err := k.OpenURL("http://u:plain@h/"); err != nil || same != "http://u:plain@h/" {
		t.Fatalf("a clear url stays: %q %v", same, err)
	}
	t.Setenv("T_DSN", dsn)
	t.Setenv("T_PW", pw)
	t.Setenv("T_PLAIN", "x")
	if err := k.RevealEnv(PurposeClickHouse, "T_DSN", "T_PW", "T_PLAIN", "T_UNSET"); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("T_PW") != "p:w/d" || os.Getenv("T_DSN") != plain || os.Getenv("T_PLAIN") != "x" {
		t.Fatalf("env after reveal: %q %q %q", os.Getenv("T_PW"), os.Getenv("T_DSN"), os.Getenv("T_PLAIN"))
	}
	t.Setenv("T_PW", pw)
	if err := Key(nil).RevealEnv(PurposeClickHouse, "T_PW"); err == nil {
		t.Fatal("a sealed variable without a key must be an error")
	}
}
