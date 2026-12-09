// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentbuilds

// The Windows one-line install run in Windows PowerShell against a test
// engine: the line and the script's functions as the engine renders them,
// never elevated and never installing (a test run elevated is skipped
// where it would install).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const testKey = "lle_0123456789abcdef0123456789abcdef0123456789abcdef"

// testEngine serves the script and a package to the test key and counts
// the requests it was sent.
type testEngine struct {
	srv      *httptest.Server
	requests atomic.Int64
	pin      string
	script   string
	pkg      []byte
}

func newTestEngine(t *testing.T, ecdsaCert bool) *testEngine {
	t.Helper()
	e := &testEngine{script: "Write-Output 'the install script ran'\r\n", pkg: []byte("PK not really a zip")}
	e.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			http.Error(w, `{"error":"the key is not known","kind":"invalid"}`, http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/agent/v1/install.ps1":
			w.Write([]byte(e.script))
		case "/api/agent/v1/package/windows/amd64":
			w.Write(e.pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	if ecdsaCert {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "engine"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		e.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	}
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	sum := sha256.Sum256(e.srv.Certificate().RawSubjectPublicKeyInfo)
	e.pin = "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
	return e
}

func (e *testEngine) install(pin string) WindowsInstall {
	sum := sha256.Sum256([]byte("program"))
	return WindowsInstall{Engine: e.srv.URL, Key: testKey, Pin: pin, Version: "1.5.0", SHA256: hex.EncodeToString(sum[:]),
		ScriptPath: "/api/agent/v1/install.ps1", PackagePath: "/api/agent/v1/package/windows/amd64"}
}

// powershell runs a script file in Windows PowerShell, not elevated
// unless the test itself is, and answers its output and whether it
// failed.
func powershell(t *testing.T, script string) (string, bool) {
	t.Helper()
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("no Windows PowerShell here")
	}
	path := filepath.Join(t.TempDir(), "test.ps1")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	return string(out), err != nil
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// TestWindowsCommandRuns: the line fetches the script with the key over a
// connection whose public key matches the pin, and runs it; with another
// pin it stops before it sends anything.
func TestWindowsCommandRuns(t *testing.T) {
	for _, ec := range []bool{false, true} {
		e := newTestEngine(t, ec)
		line, err := e.install(e.pin).Command()
		if err != nil {
			t.Fatal(err)
		}
		out, failed := powershell(t, line)
		if failed || !strings.Contains(out, "the install script ran") || e.requests.Load() != 1 {
			t.Fatalf("ecdsa %v: the line with the right pin: failed %v, %d requests:\n%s", ec, failed, e.requests.Load(), out)
		}
		other := sha256.Sum256([]byte("another key"))
		line, err = e.install("sha256//" + base64.StdEncoding.EncodeToString(other[:])).Command()
		if err != nil {
			t.Fatal(err)
		}
		out, failed = powershell(t, line)
		if !failed || !strings.Contains(out, "does not match the pin") || strings.Contains(out, "the install script ran") {
			t.Errorf("ecdsa %v: a wrong pin: failed %v:\n%s", ec, failed, out)
		}
		if n := e.requests.Load(); n != 1 {
			t.Errorf("ecdsa %v: a wrong pin still sent a request (%d in all)", ec, n)
		}
	}
	// With no pin the system checks the certificate, which this one (the
	// test server's own) does not pass.
	e := newTestEngine(t, true)
	line, err := e.install("").Command()
	if err != nil {
		t.Fatal(err)
	}
	if out, failed := powershell(t, line); !failed || e.requests.Load() != 0 {
		t.Errorf("an untrusted certificate with no pin: failed %v, %d requests:\n%s", failed, e.requests.Load(), out)
	}
}

// scriptFunctions is the rendered script without its last line, which
// installs, followed by the test's own lines.
func scriptFunctions(t *testing.T, wi WindowsInstall, test string) string {
	t.Helper()
	s, err := wi.Script()
	if err != nil {
		t.Fatal(err)
	}
	body, ok := strings.CutSuffix(s, "Install-LoglineAgent\r\n")
	if !ok {
		t.Fatal("the script does not end by installing")
	}
	return body + strings.ReplaceAll(test, "\n", "\r\n")
}

// TestWindowsScriptFunctions: the script's download checks the pin
// before it sends the key and fails on an answer other than 200, its
// digest check fails on another program, and its key pin is the
// engine's for RSA and ECDSA certificates.
func TestWindowsScriptFunctions(t *testing.T) {
	for _, ec := range []bool{false, true} {
		e := newTestEngine(t, ec)
		dir := t.TempDir()
		out, failed := powershell(t, scriptFunctions(t, e.install(e.pin), `
$tcp = [Net.Sockets.TcpClient]::new($LoglineEngine, $LoglinePort)
$tls = [Net.Security.SslStream]::new($tcp.GetStream(), $false, { $true })
$tls.AuthenticateAsClient($LoglineEngine)
Write-Output ('pin ' + (Get-LoglineKeyPin $tls.RemoteCertificate.GetRawCertData()))
$tcp.Close()
Invoke-LoglineGet $LoglinePackage '`+filepath.Join(dir, "agent.zip")+`'
Write-Output 'downloaded'
`))
		if failed || !strings.Contains(out, "pin "+strings.TrimPrefix(e.pin, "sha256//")) || !strings.Contains(out, "downloaded") {
			t.Fatalf("ecdsa %v: %s", ec, out)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "agent.zip")); err != nil || string(got) != string(e.pkg) {
			t.Errorf("ecdsa %v: the package as written: %q %v", ec, got, err)
		}
	}

	e := newTestEngine(t, true)
	other := sha256.Sum256([]byte("another key"))
	out, failed := powershell(t, scriptFunctions(t, e.install("sha256//"+base64.StdEncoding.EncodeToString(other[:])), `
Invoke-LoglineGet $LoglinePackage (Join-Path $PWD 'agent.zip')
`))
	if !failed || !strings.Contains(out, "does not match the pin") || e.requests.Load() != 0 {
		t.Errorf("a wrong pin: failed %v, %d requests:\n%s", failed, e.requests.Load(), out)
	}

	wi := e.install(e.pin)
	wi.Key = "lle_" + strings.Repeat("9", 48)
	out, failed = powershell(t, scriptFunctions(t, wi, `
Invoke-LoglineGet $LoglinePackage (Join-Path $PWD 'agent.zip')
`))
	if !failed || !strings.Contains(out, "403 Forbidden") || !strings.Contains(out, "the key is not known") {
		t.Errorf("a key the engine refuses: failed %v:\n%s", failed, out)
	}

	dir := t.TempDir()
	prog := filepath.Join(dir, "logline-agent.exe")
	if err := os.WriteFile(prog, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, failed := powershell(t, scriptFunctions(t, e.install(e.pin), `
Test-LoglineDigest '`+prog+`' $LoglineSHA256
Write-Output 'digest ok'
`)); failed || !strings.Contains(out, "digest ok") {
		t.Errorf("the right digest: %s", out)
	}
	if err := os.WriteFile(prog, []byte("another program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, failed := powershell(t, scriptFunctions(t, e.install(e.pin), `
Test-LoglineDigest '`+prog+`' $LoglineSHA256
Write-Output 'digest ok'
`)); !failed || !strings.Contains(out, "nothing was installed") || strings.Contains(out, "digest ok") {
		t.Errorf("another program: failed %v:\n%s", failed, out)
	}
}

// connectProxy is an HTTP proxy that only tunnels (CONNECT), with
// Basic credentials when wantAuth is set; it counts the tunnels.
type connectProxy struct {
	addr     string
	wantAuth string
	tunnels  atomic.Int64
	refused  atomic.Int64
}

func newConnectProxy(t *testing.T, wantAuth string) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &connectProxy{addr: ln.Addr().String(), wantAuth: wantAuth}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "tunnels only", http.StatusMethodNotAllowed)
			return
		}
		if p.wantAuth != "" && r.Header.Get("Proxy-Authorization") != p.wantAuth {
			p.refused.Add(1)
			w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			up.Close()
			return
		}
		p.tunnels.Add(1)
		conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { io.Copy(up, buf); up.Close() }()
		io.Copy(conn, up)
		conn.Close()
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return p
}

// TestWindowsInstallViaProxy: the line through a proxy, with the URL the
// page puts in (credentials and all), fetches the script through a
// CONNECT tunnel with the same pin and runs it with -Proxy; wrong
// credentials stop it at the proxy. The script's own download goes
// through the proxy too, and -Proxy takes only what it can speak.
func TestWindowsInstallViaProxy(t *testing.T) {
	e := newTestEngine(t, true)
	px := newConnectProxy(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("agent:p@ss word")))
	e.script = "param([string]$Proxy = '')\r\nWrite-Output \"the install script ran with $Proxy\"\r\n"
	good := "http://agent:p%40ss%20word@" + px.addr
	line, err := e.install(e.pin).CommandViaProxy()
	if err != nil {
		t.Fatal(err)
	}
	out, failed := powershell(t, strings.ReplaceAll(line, ProxyPlaceholder, psQuote(good)))
	if failed || !strings.Contains(out, "the install script ran with "+good) || px.tunnels.Load() != 1 || e.requests.Load() != 1 {
		t.Fatalf("through the proxy: failed %v, %d tunnels, %d requests:\n%s", failed, px.tunnels.Load(), e.requests.Load(), out)
	}
	out, failed = powershell(t, strings.ReplaceAll(line, ProxyPlaceholder, psQuote("http://agent:wrong@"+px.addr)))
	if !failed || !strings.Contains(out, "407") || e.requests.Load() != 1 {
		t.Errorf("wrong credentials: failed %v, %d requests:\n%s", failed, e.requests.Load(), out)
	}

	dir := t.TempDir()
	out, failed = powershell(t, scriptFunctions(t, e.install(e.pin), `
$LoglineProxy = Get-LoglineProxy '`+good+`'
Invoke-LoglineGet $LoglinePackage '`+filepath.Join(dir, "agent.zip")+`'
Write-Output 'downloaded'
if ($null -ne (Get-LoglineProxy 'none')) { throw 'none is not direct' }
try { Get-LoglineProxy 'socks5://proxy:1080'; Write-Output 'socks taken' } catch { Write-Output 'socks refused' }
`))
	if failed || !strings.Contains(out, "downloaded") || !strings.Contains(out, "socks refused") || px.tunnels.Load() != 2 {
		t.Fatalf("the script's download through the proxy: failed %v, %d tunnels:\n%s", failed, px.tunnels.Load(), out)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "agent.zip")); err != nil || string(got) != string(e.pkg) {
		t.Errorf("the package as written: %q %v", got, err)
	}
}

// TestWindowsScriptNotElevated: the whole script, run without
// administrator rights, says so and downloads nothing.
func TestWindowsScriptNotElevated(t *testing.T) {
	if elevated() {
		t.Skip("this test runs elevated, where the script would install the agent")
	}
	e := newTestEngine(t, true)
	s, err := e.install(e.pin).Script()
	if err != nil {
		t.Fatal(err)
	}
	out, failed := powershell(t, s)
	if !failed || !strings.Contains(out, "elevated PowerShell") || e.requests.Load() != 0 {
		t.Errorf("not elevated: failed %v, %d requests:\n%s", failed, e.requests.Load(), out)
	}
	// And through the line, as an administrator who forgot to elevate
	// would run it.
	e.script = s
	line, err := e.install(e.pin).Command()
	if err != nil {
		t.Fatal(err)
	}
	out, failed = powershell(t, line)
	if !failed || !strings.Contains(out, "elevated PowerShell") || e.requests.Load() != 1 {
		t.Errorf("the line, not elevated: failed %v, %d requests:\n%s", failed, e.requests.Load(), out)
	}
}
