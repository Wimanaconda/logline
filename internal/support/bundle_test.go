// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/install"
	mkey "github.com/Wimanaconda/logline/internal/secrets"
)

type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(b), "\n"))
	return len(b), nil
}

// rehearsal installs into a temporary root and returns its paths with
// the two secrets a bundle must never carry.
func rehearsal(t *testing.T) (install.Paths, string, string) {
	t.Helper()
	root := t.TempDir()
	inst := install.New(install.Options{Root: root, Yes: true, Out: testWriter{t}, Profile: "small"}, "test")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := inst.Paths()
	env, err := install.ReadEnv(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	store, _ := ingest.NewStore(p.EngineData())
	if store.Key, err = mkey.Load(p.MasterKey()); err != nil {
		t.Fatal(err)
	}
	hec, err := store.Input("hec")
	if err != nil {
		t.Fatal(err)
	}
	return p, env["LOGLINE_CH_PASSWORD"], hec.Tokens[0].Secret
}

// A bundle from a rehearsal install holds the report, the facts and the
// configuration, and none of the secrets: not the ClickHouse passwords
// (clear or encrypted), not the HEC token, not the key or secrets.json.
func TestBundleRedacts(t *testing.T) {
	p, pw, token := rehearsal(t)
	var out bytes.Buffer
	m, err := Write(context.Background(), &out, Options{Paths: p, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	files := readTarGz(t, out.Bytes())
	for _, want := range []string{"doctor.json", "facts.json", "config/engine.env", "config/install.json", "config/clickhouse/users.xml", "config/units/" + install.EngineUnit, "engine/inputs.json", "engine/users.json", "vector/vector.yaml", "bundle.json"} {
		if _, ok := files[want]; !ok {
			t.Errorf("bundle lacks %s (has %v)", want, m.Names())
		}
	}
	for name, content := range files {
		for _, secret := range []string{pw, token, "enc:v1:", "$argon2id$"} {
			if strings.Contains(content, secret) {
				t.Errorf("%s carries a secret (%q...)", name, secret[:4])
			}
		}
	}
	if !strings.Contains(files["config/engine.env"], "LOGLINE_CH_PASSWORD="+Redacted) || !strings.Contains(files["config/engine.env"], "logline:"+Redacted+"@127.0.0.1") {
		t.Errorf("engine.env not redacted:\n%s", files["config/engine.env"])
	}
	if !strings.Contains(files["engine/inputs.json"], `"secret": "`+Redacted+`"`) || !strings.Contains(files["engine/inputs.json"], `"name": "default"`) {
		t.Errorf("inputs.json: the token secret is redacted and its name kept:\n%s", files["engine/inputs.json"])
	}
	if !strings.Contains(files["config/clickhouse/users.xml"], "<password_sha256_hex>"+Redacted+"<") {
		t.Error("users.xml hashes not redacted")
	}
	for _, never := range []string{"master.key", "secrets.json", "sessions.json", "tokens.json"} {
		for name := range files {
			if strings.HasSuffix(name, never) || strings.Contains(name, "/sessions/") {
				t.Errorf("%s must never be in a bundle", name)
			}
		}
	}
	// The manifest names every file with its size, and bundle.json
	// inside the archive lists the same files and the redaction line.
	if len(m.Files) != len(files) {
		t.Errorf("manifest lists %d files, the archive holds %d", len(m.Files), len(files))
	}
	for _, f := range m.Files {
		if f.Name != "bundle.json" && int64(len(files[f.Name])) != f.Size {
			t.Errorf("%s: manifest says %d bytes, the archive has %d", f.Name, f.Size, len(files[f.Name]))
		}
	}
	var inside Manifest
	if err := json.Unmarshal([]byte(files["bundle.json"]), &inside); err != nil {
		t.Fatal(err)
	}
	if len(inside.Files) != len(m.Files) || !inside.Has("doctor.json") || !inside.Has("bundle.json") || inside.Redaction != RedactionLine || len(inside.Excluded) == 0 {
		t.Errorf("bundle.json: %+v", inside)
	}
	if len(m.Parts) != 4 || m.Since != "1h0m0s" {
		t.Errorf("manifest parts %v since %s", m.Parts, m.Since)
	}
	// No ClickHouse in a rehearsal: said, not failed.
	if !strings.Contains(strings.Join(m.Missing, "\n"), "clickhouse/") {
		t.Errorf("missing list: %v", m.Missing)
	}
}

// Each part can be left out, and the files follow the parts.
func TestBundleParts(t *testing.T) {
	p, _, _ := rehearsal(t)
	cases := []struct {
		parts   []string
		want    []string
		without []string
	}{
		{[]string{PartDoctor}, []string{"doctor.json", "facts.json", "bundle.json"}, []string{"config/engine.env", "engine/inputs.json", "vector/vector.yaml"}},
		{[]string{PartConfig}, []string{"config/engine.env", "vector/vector.yaml", "config/units/" + install.EngineUnit}, []string{"doctor.json", "engine/inputs.json"}},
		{[]string{PartStores}, []string{"engine/inputs.json", "engine/users.json"}, []string{"doctor.json", "config/engine.env"}},
		{[]string{PartLogs}, []string{"bundle.json"}, []string{"doctor.json", "config/engine.env", "engine/inputs.json"}},
		{[]string{PartStores, PartConfig}, []string{"engine/inputs.json", "config/engine.env"}, []string{"doctor.json"}},
	}
	for _, c := range cases {
		var out bytes.Buffer
		m, err := Write(context.Background(), &out, Options{Paths: p, Parts: c.parts, Since: 6 * time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		files := readTarGz(t, out.Bytes())
		for _, w := range c.want {
			if _, ok := files[w]; !ok {
				t.Errorf("parts %v: lacks %s (has %v)", c.parts, w, m.Names())
			}
		}
		for _, w := range c.without {
			if _, ok := files[w]; ok {
				t.Errorf("parts %v: holds %s", c.parts, w)
			}
		}
		if strings.Join(m.Parts, ",") != strings.Join(c.parts, ",") || m.Since != "6h0m0s" {
			t.Errorf("parts %v: manifest %v %s", c.parts, m.Parts, m.Since)
		}
	}
	if _, err := Write(context.Background(), io.Discard, Options{Paths: p, Parts: []string{"journal"}}); err == nil || !strings.Contains(err.Error(), "unknown part") {
		t.Errorf("an unknown part: %v", err)
	}
	if got, err := ParseParts(" Logs, config ,logs"); err != nil || strings.Join(got, ",") != "logs,config" {
		t.Errorf("ParseParts: %v %v", got, err)
	}
	if got, _ := ParseParts(""); len(got) != 4 {
		t.Errorf("ParseParts(\"\"): %v", got)
	}
}

// Build writes a private file, says how big it is, and ReadFile serves
// one file of it for the preview.
func TestBuildAndReadFile(t *testing.T) {
	p, _, _ := rehearsal(t)
	dir := t.TempDir()
	res, err := Build(context.Background(), Options{Paths: p, Dir: dir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() == 0 || st.Size() != res.Manifest.Bytes || !strings.HasPrefix(st.Name(), "logline-support-") {
		t.Errorf("built %s: %d bytes, manifest says %d", res.Path, st.Size(), res.Manifest.Bytes)
	}
	data, err := ReadFile(res.Path, "config/engine.env")
	if err != nil || !strings.Contains(string(data), "LOGLINE_CH_PASSWORD="+Redacted) {
		t.Errorf("ReadFile: %v %q", err, data)
	}
	if !IsText(data) {
		t.Error("engine.env is text")
	}
	if _, err := ReadFile(res.Path, "no/such.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	if IsText([]byte("a\x00b")) || !IsText([]byte("héllo")) {
		t.Error("IsText")
	}
	// An exact path is honoured, and a failure leaves no file.
	exact := dir + "/mine.tar.gz"
	if res2, err := Build(context.Background(), Options{Paths: p, Out: exact}); err != nil || res2.Path != exact {
		t.Errorf("Build with Out: %v %v", res2, err)
	}
	if _, err := Build(context.Background(), Options{Paths: p, Out: exact}); err == nil {
		t.Error("an existing file must not be overwritten")
	}
}

func TestRedactValueAndEnv(t *testing.T) {
	out, err := redactJSON([]byte(`{"a":{"token":"t1","tokens":[{"name":"x","secret":"s"}],"password_hash":"h","ok":"keep"},"list":[{"key":"k"}],"empty":{"secret":""}}`))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, bad := range []string{`"t1"`, `"s"`, `"h"`, `"k"`} {
		if strings.Contains(s, bad) {
			t.Errorf("redactJSON left %s:\n%s", bad, s)
		}
	}
	if !strings.Contains(s, `"keep"`) || !strings.Contains(s, `"name": "x"`) || !strings.Contains(s, `"secret": ""`) {
		t.Errorf("redactJSON changed too much:\n%s", s)
	}
	if _, err := redactJSON([]byte("not json")); err == nil {
		t.Error("bad JSON must be refused, not passed through")
	}
	env, _ := redactEnv([]byte("# c\nLOGLINE_CH_DSN=http://u:p@h:8123\nLOGLINE_CH_PASSWORD=x\nLOGLINE_HEC_TOKEN=y\nLOGLINE_ADDR=0.0.0.0:443\n"))
	e := string(env)
	if strings.Contains(e, ":p@") || strings.Contains(e, "=x\n") || strings.Contains(e, "=y\n") || !strings.Contains(e, "LOGLINE_ADDR=0.0.0.0:443") {
		t.Errorf("redactEnv:\n%s", e)
	}
}

func readTarGz(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	files := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		files[hdr.Name] = string(b)
	}
	return files
}
