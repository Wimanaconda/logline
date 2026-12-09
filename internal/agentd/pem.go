// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import "encoding/pem"

type pemBlock = pem.Block

// decodePEM is pem.Decode, skipping blocks that are not certificates.
func decodePEM(rest []byte) (*pemBlock, []byte) {
	for {
		b, r := pem.Decode(rest)
		if b == nil {
			return nil, r
		}
		if b.Type == "CERTIFICATE" {
			return b, r
		}
		rest = r
	}
}
