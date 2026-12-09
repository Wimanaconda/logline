// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentbuilds

import (
	"strings"
	"testing"
)

func testWindowsInstall() WindowsInstall {
	return WindowsInstall{Engine: "https://engine.example:8443", Key: "lle_" + strings.Repeat("ab", 24),
		Pin: "sha256//" + strings.Repeat("A", 43) + "=", Version: "1.5.0", SHA256: strings.Repeat("0f", 32),
		ScriptPath: "/api/agent/v1/install.ps1", PackagePath: "/api/agent/v1/package/windows/amd64"}
}

// TestWindowsCommand: the line holds what it is given (the engine's host
// and port, the key, the pin and the script's path), checks the pin with
// a comparison that minds case, and with no pin leaves the check to the
// system.
func TestWindowsCommand(t *testing.T) {
	wi := testWindowsInstall()
	line, err := wi.Command()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"$h='engine.example'", "TcpClient]::new($h,8443)", "$k='" + wi.Key + "'",
		"if($p-cne'" + strings.Repeat("A", 43) + "=')", "GET /api/agent/v1/install.ps1 HTTP/1.0`r`nHost: engine.example:8443`r`nAuthorization: Bearer $k",
		"SslStream]::new($c.GetStream(),$false,{$true})", "AuthenticateAsClient($h,$null,'Tls12',$false)",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the line has no %q:\n%s", want, line)
		}
	}
	if strings.Contains(line, "\n") || !strings.HasPrefix(line, "&{") || !strings.HasSuffix(line, "}") {
		t.Errorf("not one line in a block of its own:\n%s", line)
	}
	// The pin is checked before the request, which carries the key.
	if strings.Index(line, "-cne") > strings.Index(line, "$w.Write(") {
		t.Error("the request is written before the pin is checked")
	}

	wi.Pin = ""
	line, err = wi.Command()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(line, "-cne") || strings.Contains(line, "{$true}") || !strings.Contains(line, "{$args[3]-eq0}") {
		t.Errorf("a public certificate's line:\n%s", line)
	}

	wi = testWindowsInstall()
	wi.Engine = "https://[fd00::1]"
	line, err = wi.Command()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "$h='fd00::1'") || !strings.Contains(line, "::new($h,443)") || !strings.Contains(line, "Host: [fd00::1]:443`r`n") {
		t.Errorf("an IPv6 engine on the default port:\n%s", line)
	}
}

// TestWindowsInstallRefuses: a value outside its form is refused, not
// escaped into PowerShell.
func TestWindowsInstallRefuses(t *testing.T) {
	for name, change := range map[string]func(*WindowsInstall){
		"a quote in the host": func(w *WindowsInstall) { w.Engine = "https://engine'.example" },
		"a dollar in the key": func(w *WindowsInstall) { w.Key = "lle_$x" },
		"http":                func(w *WindowsInstall) { w.Engine = "http://engine.example" },
		"a path":              func(w *WindowsInstall) { w.Engine = "https://engine.example/x" },
		"a pin without sha256//": func(w *WindowsInstall) {
			w.Pin = strings.Repeat("A", 43) + "="
		},
		"a short pin":           func(w *WindowsInstall) { w.Pin = "sha256//cGlu" },
		"a digest not hex":      func(w *WindowsInstall) { w.SHA256 = strings.Repeat("zz", 32) },
		"a version with quotes": func(w *WindowsInstall) { w.Version = "1.5.0'" },
		"a script path":         func(w *WindowsInstall) { w.ScriptPath = "/x y" },
	} {
		wi := testWindowsInstall()
		change(&wi)
		if _, err := wi.Command(); err == nil {
			t.Errorf("%s: the line was made", name)
		}
		if _, err := wi.Script(); err == nil {
			t.Errorf("%s: the script was made", name)
		}
	}
}

// TestWindowsScript: the script holds what it is given, in strings that
// expand nothing, with Windows line ends, and ends by installing.
func TestWindowsScript(t *testing.T) {
	wi := testWindowsInstall()
	s, err := wi.Script()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"$LoglineEngine = 'engine.example'\r\n", "$LoglinePort = 8443\r\n", "$LoglineHostHeader = 'engine.example:8443'\r\n",
		"$LoglineKey = '" + wi.Key + "'\r\n", "$LoglinePin = '" + strings.Repeat("A", 43) + "='\r\n",
		"$LoglineVersion = '1.5.0'\r\n", "$LoglineSHA256 = '" + wi.SHA256 + "'\r\n",
		"$LoglinePackage = '/api/agent/v1/package/windows/amd64'\r\n",
		"enrolls it with the engine at https://engine.example:8443.", WindowsUninstall,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the script has no %q", want)
		}
	}
	if strings.Contains(strings.ReplaceAll(s, "\r\n", ""), "\n") {
		t.Error("a line ends without CRLF")
	}
	if strings.Contains(s, "__") {
		t.Error("a placeholder is left")
	}
	if !strings.HasSuffix(s, "\r\nInstall-LoglineAgent\r\n") {
		t.Error("the script does not end by installing")
	}
	// The elevation check comes before anything is downloaded.
	body := s[strings.Index(s, "function Install-LoglineAgent"):]
	if strings.Index(body, "Test-LoglineElevated") > strings.Index(body, "Invoke-LoglineGet") {
		t.Error("the script downloads before it checks it is elevated")
	}
	wi.Pin = ""
	s, err = wi.Script()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "$LoglinePin = ''\r\n") {
		t.Error("a public certificate's script has a pin")
	}
}

// TestWindowsCommandViaProxy: the line through a proxy opens a CONNECT
// tunnel to the engine's address at the proxy the page puts in, checks
// the same pin over it, and runs the script with -Proxy.
func TestWindowsCommandViaProxy(t *testing.T) {
	wi := testWindowsInstall()
	line, err := wi.CommandViaProxy()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"$x=" + ProxyPlaceholder + ";", "CONNECT engine.example:8443 HTTP/1.1`r`nHost: engine.example:8443`r`n",
		"SslStream]::new($n,$false,{$true})", "if($p-cne'" + strings.Repeat("A", 43) + "=')", " -Proxy $x}",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the line has no %q:\n%s", want, line)
		}
	}
	if strings.Count(line, ProxyPlaceholder) != 1 || strings.Contains(line, "\n") {
		t.Errorf("one placeholder on one line:\n%s", line)
	}
	if strings.Index(line, "CONNECT") > strings.Index(line, "AuthenticateAsClient") || strings.Index(line, "-cne") > strings.Index(line, "$w.Write(") {
		t.Error("the tunnel comes before the TLS, and the pin before the request")
	}
	direct, _ := wi.Command()
	if strings.Contains(direct, "CONNECT") || strings.Contains(direct, "-Proxy") || strings.Contains(direct, ProxyPlaceholder) {
		t.Errorf("the direct line names a proxy:\n%s", direct)
	}
	s, err := wi.Script()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\r\nparam([string]$Proxy = '')\r\n", "function Get-LoglineProxy", "function Open-LoglineConnection",
		"$LoglineProxy = Get-LoglineProxy $Proxy", "$installArgs += @('--proxy', $Proxy)"} {
		if !strings.Contains(s, want) {
			t.Errorf("the script has no %q", want)
		}
	}
}
