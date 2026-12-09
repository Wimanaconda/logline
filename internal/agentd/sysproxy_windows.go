// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinHTTP's machine proxy (netsh winhttp set proxy), the one Windows
// services use (D-PX-18); the per-user Internet Options proxy belongs to
// a logged-on user, not to a service.
var (
	procWinHTTPGetDefaultProxyConfiguration = windows.NewLazySystemDLL("winhttp.dll").NewProc("WinHttpGetDefaultProxyConfiguration")
	procGlobalFree                          = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

// winhttpProxyInfo is WINHTTP_PROXY_INFO.
type winhttpProxyInfo struct {
	AccessType  uint32
	Proxy       *uint16
	ProxyBypass *uint16
}

// readSystemProxy reads WinHTTP's machine proxy.
func readSystemProxy() (SystemProxy, error) {
	if err := procWinHTTPGetDefaultProxyConfiguration.Find(); err != nil {
		return SystemProxy{Source: "WinHTTP"}, err
	}
	var info winhttpProxyInfo
	r, _, err := procWinHTTPGetDefaultProxyConfiguration.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return SystemProxy{Source: "WinHTTP"}, fmt.Errorf("WinHttpGetDefaultProxyConfiguration: %w", err)
	}
	proxy, bypass := windows.UTF16PtrToString(info.Proxy), windows.UTF16PtrToString(info.ProxyBypass)
	// The strings are WinHTTP's to give and the caller's to free.
	for _, p := range []*uint16{info.Proxy, info.ProxyBypass} {
		if p != nil {
			procGlobalFree.Call(uintptr(unsafe.Pointer(p))) // best effort: a few bytes every five minutes at worst
		}
	}
	return parseWinHTTP(info.AccessType, proxy, bypass), nil
}
