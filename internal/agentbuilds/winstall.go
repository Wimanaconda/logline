// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentbuilds

// The one-line install for Windows (docs/AGENT.md, "Enrollment keys";
// #383). PowerShell has no public key pin as curl does, and its web
// cmdlets differ between Windows PowerShell 5.1 and PowerShell 7, so both
// the line and the script it fetches open the TLS connection themselves
// (SslStream over a TcpClient), take whatever certificate the engine
// serves, and check its public key against the engine's pin before a
// byte of the request, which carries the key, is sent. With a public
// certificate the system's usual check applies instead and there is no
// pin. The requests are HTTP/1.0, so the answer ends with the connection
// and has no chunks to undo.

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// WindowsInstall is what the Windows one-line install and its script are
// made with.
type WindowsInstall struct {
	Engine string // the engine's URL, https://host[:port]
	Key    string // the enrollment key, lle_...
	// Pin is the engine certificate's public key pin as curl takes it
	// (sha256//<base64>, Pin); "" for a publicly trusted certificate,
	// which the system checks.
	Pin         string
	Version     string // of the build
	SHA256      string // of the program, from the manifest
	ScriptPath  string // the script's path on the engine
	PackagePath string // the package's path on the engine
}

// WindowsUninstall is the line that removes the agent the one-line
// install put on a Windows host: the service, its program, its state and
// agent.json.
const WindowsUninstall = `& "$env:ProgramData\Logline Agent\bin\logline-agent.exe" uninstall --purge`

var (
	winKeyRe     = regexp.MustCompile(`^lle_[0-9a-f]{16,64}$`)
	winPinRe     = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	winHostRe    = regexp.MustCompile(`^[A-Za-z0-9.\-:]+$`)
	winPathRe    = regexp.MustCompile(`^/[A-Za-z0-9/._\-]+$`)
	winVersionRe = regexp.MustCompile(`^[0-9A-Za-z.+\-]{1,64}$`)
)

// target checks every value the line and the script are made with (each
// goes into PowerShell, and a value outside its form is refused rather
// than escaped) and answers the host to connect to, its port, the Host
// header and the pin's base64.
func (w WindowsInstall) target() (host, port, hostHeader, pin string, err error) {
	u, err := url.Parse(w.Engine)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return "", "", "", "", fmt.Errorf("%q is not an engine address (https://host:port)", w.Engine)
	}
	host, port = u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	if !winHostRe.MatchString(host) {
		return "", "", "", "", fmt.Errorf("the host %q is not one the install line takes", host)
	}
	if strings.Contains(host, ":") {
		hostHeader = "[" + host + "]:" + port
	} else {
		hostHeader = net.JoinHostPort(host, port)
	}
	if w.Pin != "" {
		b64, ok := strings.CutPrefix(w.Pin, "sha256//")
		if !ok || !winPinRe.MatchString(b64) {
			return "", "", "", "", errors.New("the pin is not sha256//<base64 of 32 bytes>")
		}
		pin = b64
	}
	switch {
	case !winKeyRe.MatchString(w.Key):
		return "", "", "", "", errors.New("the key is not an enrollment key")
	case !winVersionRe.MatchString(w.Version):
		return "", "", "", "", fmt.Errorf("the version %q is not one the install line takes", w.Version)
	case !hexRe.MatchString(w.SHA256):
		return "", "", "", "", errors.New("the build's SHA-256 is not 64 hex digits")
	case !winPathRe.MatchString(w.ScriptPath) || !winPathRe.MatchString(w.PackagePath):
		return "", "", "", "", errors.New("the engine's paths are not plain")
	}
	return host, port, hostHeader, pin, nil
}

// ProxyPlaceholder stands for the proxy's URL in the lines made for an
// install through a proxy (CommandViaProxy, and the Linux and macOS line
// the engine makes): the Agents page puts the URL there, quoted for the
// shell, so a proxy's credentials never go to the engine.
const ProxyPlaceholder = "__PROXY__"

// Command is the one line an administrator pastes into an elevated
// PowerShell (5.1 or 7): it fetches the script from the engine with the
// key, over a connection whose public key it checked against the pin
// first, and runs it.
func (w WindowsInstall) Command() (string, error) { return w.command(false) }

// CommandViaProxy is Command through an HTTP proxy: the connection is a
// CONNECT tunnel through the proxy at ProxyPlaceholder (a PowerShell
// string, http://[user:password@]host:port), which carries the same
// pinned TLS, and the script runs with -Proxy, so its download and the
// agent take the proxy too.
func (w WindowsInstall) CommandViaProxy() (string, error) { return w.command(true) }

func (w WindowsInstall) command(viaProxy bool) (string, error) {
	host, port, hostHeader, pin, err := w.target()
	if err != nil {
		return "", err
	}
	check, verify := `{$true}`, ""
	if pin == "" {
		// A public certificate: the system's check, the name included.
		check = `{$args[3]-eq0}`
	} else {
		// The SubjectPublicKeyInfo of the certificate, found by walking
		// its DER: into the certificate and its tbsCertificate, past the
		// version when there is one, the serial, the signature's
		// algorithm, the issuer, the validity and the subject.
		verify = `$d=$s.RemoteCertificate.GetRawCertData();$i=0;$p='';foreach($o in 'eeossssst'.ToCharArray()){$l=$d[$i+1];$m=2;if($l-gt127){$m=$l-126;$l=0;for($j=2;$j-lt$m;$j++){$l=$l*256+$d[$i+$j]}};if($o-eq'e'){$i+=$m}elseif($o-eq's'-or($o-eq'o'-and$d[$i]-eq160)){$i+=$m+$l}elseif($o-eq't'){$p=[Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash($d,$i,$m+$l))}};` +
			`if($p-cne` + psQuote(pin) + `){$c.Close();throw "the engine's certificate does not match the pin; nothing was sent. Make a new key on the Agents page, from an address this host reaches."};`
	}
	open, stream, run := `$c=[Net.Sockets.TcpClient]::new($h,`+port+`);`, `$c.GetStream()`, ``
	if viaProxy {
		// A CONNECT tunnel through the proxy, with its credentials when
		// the URL has them; the answer's head is read to its blank line.
		open = `$x=` + ProxyPlaceholder + `;$q=[Uri]$x;$c=[Net.Sockets.TcpClient]::new($q.Host,$q.Port);$n=$c.GetStream();$a='';` +
			`if($q.UserInfo){$a='Proxy-Authorization: Basic '+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([Uri]::UnescapeDataString($q.UserInfo)))+"` + "`r`n" + `"};` +
			`$e=[Text.Encoding]::ASCII.GetBytes("CONNECT ` + hostHeader + ` HTTP/1.1` + "`r`n" + `Host: ` + hostHeader + "`r`n" + `$a` + "`r`n" + `");$n.Write($e,0,$e.Length);$z='';` +
			`while(-not$z.EndsWith("` + "`r`n`r`n" + `")){$y=$n.ReadByte();if($y-lt0-or$z.Length-gt16384){$c.Close();throw "the proxy closed the connection"};$z+=[char]$y};` +
			`if($z-notmatch'^HTTP/1\.[01] 200'){$c.Close();throw "the proxy did not open a tunnel to the engine: $z"};`
		stream, run = `$n`, ` -Proxy $x`
	}
	return `&{$h=` + psQuote(host) + `;$k=` + psQuote(w.Key) + `;` + open +
		`$s=[Net.Security.SslStream]::new(` + stream + `,$false,` + check + `);$s.AuthenticateAsClient($h,$null,'Tls12',$false);` + verify +
		`$w=[IO.StreamWriter]::new($s);$w.Write("GET ` + w.ScriptPath + ` HTTP/1.0` + "`r`n" + `Host: ` + hostHeader + "`r`n" + `Authorization: Bearer $k` + "`r`n`r`n" + `");$w.Flush();` +
		`$r=[IO.StreamReader]::new($s).ReadToEnd();$c.Close();$b=$r.IndexOf("` + "`r`n`r`n" + `");` +
		`if($b-lt0-or$r-notmatch'^HTTP/1\.[01] 200 '){throw "the engine answered: $r"};& ([scriptblock]::Create($r.Substring($b+4)))` + run + `}`, nil
}

// Script is install.ps1 for one key: it checks it runs elevated,
// downloads the package over the pinned connection, checks the program's
// SHA-256 against the manifest's, and runs the program's install, which
// registers and starts the service and waits for it to enroll. Its
// functions are the ones the tests run (winstall_windows_test.go); the
// last line calls Install-LoglineAgent.
func (w WindowsInstall) Script() (string, error) {
	host, port, hostHeader, pin, err := w.target()
	if err != nil {
		return "", err
	}
	r := strings.NewReplacer(
		"__URL__", "https://"+hostHeader,
		"__HOST__", psQuote(host),
		"__PORT__", port,
		"__HOSTHEADER__", psQuote(hostHeader),
		"__KEY__", psQuote(w.Key),
		"__PIN__", psQuote(pin),
		"__VERSION__", psQuote(w.Version),
		"__SHA256__", psQuote(w.SHA256),
		"__PACKAGE__", psQuote(w.PackagePath),
		"__UNINSTALL__", WindowsUninstall,
	)
	return crlf(r.Replace(windowsScript)), nil
}

// psQuote is a PowerShell string that expands nothing.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

const windowsScript = `# Installs the Logline collection agent on this Windows host as the
# LoglineAgent service and enrolls it with the engine at __URL__.
# The engine made this script for one enrollment key, which it holds:
# keep it to people who may add hosts (docs/AGENT.md, "Enrollment keys").
#
# It downloads the agent from the engine over TLS (checking the engine's
# public key against its pin when the engine's certificate is its own),
# checks the program's SHA-256 against the engine's manifest, and runs
# "logline-agent.exe install", which puts the agent in
# %ProgramData%\Logline Agent, registers and starts the service, and
# waits for it to enroll. Run it in an elevated PowerShell.
#
# Through a proxy: -Proxy http://proxy:8080 (with user:password@ before
# the host when the proxy wants them), or -Proxy system for the proxy
# Windows gives this session. The download goes through it in a CONNECT
# tunnel that carries the same checked TLS, and the agent's agent.json
# gets it ("system" there is the machine's WinHTTP proxy, which
# "netsh winhttp import proxy source=ie" copies from this session's).
#
# Remove the agent (the service, its program, its state and agent.json):
#   __UNINSTALL__

param([string]$Proxy = '')

$ErrorActionPreference = 'Stop'
$LoglineEngine = __HOST__
$LoglinePort = __PORT__
$LoglineHostHeader = __HOSTHEADER__
$LoglineKey = __KEY__
$LoglinePin = __PIN__
$LoglineVersion = __VERSION__
$LoglineSHA256 = __SHA256__
$LoglinePackage = __PACKAGE__
$LoglineProxy = $null

# Test-LoglineElevated says whether this PowerShell runs as an
# administrator with its rights in force (elevated).
function Test-LoglineElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Get-LoglineKeyPin is the base64 of the SHA-256 of a certificate's
# SubjectPublicKeyInfo (the engine's pin), from the certificate's DER.
function Get-LoglineKeyPin([byte[]]$Der) {
    $i = 0
    foreach ($step in 'enter', 'enter', 'version', 'skip', 'skip', 'skip', 'skip', 'skip', 'take') {
        $len = [int]$Der[$i + 1]
        $head = 2
        if ($len -gt 127) {
            $head = 2 + $len - 128
            $len = 0
            for ($j = 2; $j -lt $head; $j++) { $len = $len * 256 + $Der[$i + $j] }
        }
        switch ($step) {
            'enter' { $i += $head }
            'version' { if ($Der[$i] -eq 0xA0) { $i += $head + $len } }
            'skip' { $i += $head + $len }
            'take' { return [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash($Der, $i, $head + $len)) }
        }
    }
}

# Get-LoglineProxy is the proxy the downloads go through, a [Uri], or
# $null to go direct: -Proxy's URL (an http:// proxy), or with "system"
# the proxy Windows gives this session for the engine's address.
function Get-LoglineProxy([string]$Setting) {
    if (-not $Setting -or $Setting -eq 'none' -or $Setting -eq 'environment') { return $null }
    if ($Setting -eq 'system') {
        $target = [Uri]"https://$LoglineHostHeader/"
        $found = [Net.WebRequest]::GetSystemWebProxy().GetProxy($target)
        if (-not $found -or $found.Authority -eq $target.Authority) { return $null }
        return $found
    }
    $u = $null
    if (-not [Uri]::TryCreate($Setting, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'http' -or -not $u.Host) {
        throw "-Proxy takes system, none, or an http:// proxy's URL (http://proxy:8080); the agent itself also takes https:// and socks5:// proxies (logline-agent proxy set)"
    }
    return $u
}

# Open-LoglineConnection opens a connection to the engine: directly, or
# through $LoglineProxy's CONNECT tunnel. It answers the TcpClient and
# the stream to speak TLS over.
function Open-LoglineConnection {
    if (-not $LoglineProxy) {
        $tcp = [Net.Sockets.TcpClient]::new($LoglineEngine, $LoglinePort)
        return $tcp, $tcp.GetStream()
    }
    $tcp = [Net.Sockets.TcpClient]::new($LoglineProxy.Host, $LoglineProxy.Port)
    $net = $tcp.GetStream()
    $auth = ''
    if ($LoglineProxy.UserInfo) {
        $auth = 'Proxy-Authorization: Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([Uri]::UnescapeDataString($LoglineProxy.UserInfo))) + "` + "`r`n" + `"
    }
    $connect = [Text.Encoding]::ASCII.GetBytes("CONNECT $LoglineHostHeader HTTP/1.1` + "`r`n" + `Host: $LoglineHostHeader` + "`r`n" + `$auth` + "`r`n" + `")
    $net.Write($connect, 0, $connect.Length)
    $head = ''
    while (-not $head.EndsWith("` + "`r`n`r`n" + `")) {
        $b = $net.ReadByte()
        if ($b -lt 0 -or $head.Length -gt 16384) {
            $tcp.Close()
            throw "the proxy $($LoglineProxy.Authority) closed the connection before it opened a tunnel to $LoglineHostHeader"
        }
        $head += [char]$b
    }
    if ($head -notmatch '^HTTP/1\.[01] 200') {
        $tcp.Close()
        throw "the proxy $($LoglineProxy.Authority) did not open a tunnel to ${LoglineHostHeader}: $(($head -split "` + "`r`n" + `")[0])"
    }
    return $tcp, $net
}

# Invoke-LoglineGet fetches a path from the engine into a file. It checks
# the engine's public key against the pin before it sends the request,
# which carries the key, and fails on any answer but 200.
function Invoke-LoglineGet([string]$Path, [string]$OutFile) {
    $tcp, $stream = Open-LoglineConnection
    try {
        if ($LoglinePin) { $check = { $true } } else { $check = { $args[3] -eq [Net.Security.SslPolicyErrors]::None } }
        $tls = [Net.Security.SslStream]::new($stream, $false, $check)
        $tls.AuthenticateAsClient($LoglineEngine, $null, 'Tls12', $false)
        if ($LoglinePin) {
            $got = Get-LoglineKeyPin $tls.RemoteCertificate.GetRawCertData()
            if ($got -cne $LoglinePin) {
                throw "the engine's certificate at $LoglineHostHeader does not match the pin this script was made with (it has sha256//$got); nothing was sent. Make a new key on the engine's Agents page, from an address this host reaches."
            }
        }
        $request = [Text.Encoding]::ASCII.GetBytes("GET $Path HTTP/1.0` + "`r`n" + `Host: $LoglineHostHeader` + "`r`n" + `Authorization: Bearer $LoglineKey` + "`r`n" + `User-Agent: logline-agent-install` + "`r`n`r`n" + `")
        $tls.Write($request, 0, $request.Length)
        $tls.Flush()
        $buffer = [IO.MemoryStream]::new()
        $tls.CopyTo($buffer)
        $all = $buffer.ToArray()
    } finally {
        $tcp.Close()
    }
    $end = -1
    for ($i = 0; $i + 3 -lt $all.Length; $i++) {
        if ($all[$i] -eq 13 -and $all[$i + 1] -eq 10 -and $all[$i + 2] -eq 13 -and $all[$i + 3] -eq 10) { $end = $i; break }
    }
    if ($end -lt 0) { throw "the engine's answer to $Path was cut short" }
    $status = ([Text.Encoding]::ASCII.GetString($all, 0, $end) -split "` + "`r`n" + `")[0]
    $body = [byte[]]::new($all.Length - $end - 4)
    [Array]::Copy($all, $end + 4, $body, 0, $body.Length)
    if ($status -notmatch '^HTTP/1\.[01] 200 ') {
        throw "the engine answered $Path with ${status}: $([Text.Encoding]::UTF8.GetString($body))"
    }
    [IO.File]::WriteAllBytes($OutFile, $body)
}

# Test-LoglineDigest fails unless a file's SHA-256 is the one wanted.
function Test-LoglineDigest([string]$File, [string]$Want) {
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLowerInvariant()
    if ($got -cne $Want) {
        throw "the downloaded agent's SHA-256 is $got, and the engine's manifest says $Want; nothing was installed"
    }
}

# Install-LoglineAgent does the install in a folder of its own under the
# temporary folder, which it removes afterwards (agent.json there holds
# the key; the install copies what it keeps).
function Install-LoglineAgent {
    if (-not (Test-LoglineElevated)) {
        throw 'the agent installs as a service: run the line in an elevated PowerShell (Run as administrator); nothing was downloaded'
    }
    $LoglineProxy = Get-LoglineProxy $Proxy
    $work = Join-Path ([IO.Path]::GetTempPath()) ('logline-agent-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $zip = Join-Path $work 'agent.zip'
        $through = ''
        if ($LoglineProxy) { $through = " through the proxy $($LoglineProxy.Authority)" }
        Write-Host "Downloading the Logline agent $LoglineVersion from $LoglineHostHeader$through"
        Invoke-LoglineGet $LoglinePackage $zip
        Expand-Archive -LiteralPath $zip -DestinationPath $work
        $exe = Get-ChildItem -LiteralPath $work -Recurse -Filter 'logline-agent.exe' | Select-Object -First 1
        if (-not $exe) { throw 'the package holds no logline-agent.exe' }
        Test-LoglineDigest $exe.FullName $LoglineSHA256
        $installArgs = @('install', '--config', (Join-Path $exe.DirectoryName 'agent.json'))
        if ($Proxy) { $installArgs += @('--proxy', $Proxy) }
        & $exe.FullName @installArgs
        if ($LASTEXITCODE -ne 0) { throw "logline-agent install failed (exit code $LASTEXITCODE)" }
        Write-Host 'Remove it with:'
        Write-Host '  __UNINSTALL__'
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Install-LoglineAgent
`
