// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"reflect"
	"testing"
)

// The witness's version record lives at /logline/nodes/<name>. On a
// cluster whose data nodes all run 1.2, nothing has made /logline, so
// every ancestor has to be made first (found in the 1.3.0 rehearsal: the
// witness's record was never written and the first data node's upgrade
// refused "the witness goes first").
func TestKeeperPathsMakesEveryAncestor(t *testing.T) {
	for _, c := range []struct {
		path string
		want []string
	}{
		{"/logline/nodes/witness", []string{"/logline", "/logline/nodes", "/logline/nodes/witness"}},
		{KeeperMembershipNode, []string{"/logline", "/logline/membership"}},
		{"/a", []string{"/a"}},
	} {
		if got := keeperPaths(c.path); !reflect.DeepEqual(got, c.want) {
			t.Errorf("keeperPaths(%q) = %q, want %q", c.path, got, c.want)
		}
	}
	if got := keeperPaths(KeeperNodesPath + "/witness"); got[0] != "/logline" {
		t.Errorf("the version record's first znode is %q, want /logline", got[0])
	}
}

// keeper-client exits 0 when a query fails and says why on stderr; these
// are the lines ClickHouse 26.8's keeper-client printed on the lab.
func TestKeeperFailureReadsStderr(t *testing.T) {
	for _, c := range []struct {
		stderr string
		noNode bool
		fails  bool
	}{
		{"", false, false},
		{"\n", false, false},
		{"Coordination error: No node, path /logline/nodes", true, true},
		{"Can't get data for node '/nope': node doesn't exist", true, true},
		{"Coordination error: Connection loss", false, true},
		{"Code: 999. DB::Exception: Session expired", false, true},
	} {
		err := keeperFailure(c.stderr)
		if (err != nil) != c.fails {
			t.Errorf("keeperFailure(%q) = %v, want a failure: %v", c.stderr, err, c.fails)
		}
		if errors.Is(err, errKeeperNoNode) != c.noNode {
			t.Errorf("keeperFailure(%q) = %v, want errKeeperNoNode: %v", c.stderr, err, c.noNode)
		}
	}
}
