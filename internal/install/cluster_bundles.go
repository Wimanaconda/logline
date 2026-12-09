// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
)

// The bundles a node made (D328-2). A bundle holds the cluster's master
// key and CA key; `cluster join` deletes the copy it used, and the copy
// on the node that made it stayed until someone deleted it by hand.
// Since 1.4.0 that node records each bundle it writes (root's alone) and
// its helper, at each membership it applies, deletes the bundles whose
// join is no longer waiting: used, cancelled (`cluster bundle --cancel`)
// or expired. A file is deleted only while it still is that bundle: a
// file at the path that holds another token, or none, is left alone.

// ClusterBundles is the record of the bundles this node wrote: one file
// per bundle, named by its token's hash, so the bundle being written and
// the helper's sweep at the same moment never write the same file.
func (p Paths) ClusterBundles() string { return filepath.Join(p.Data(), "cluster-bundles") }

// bundleRecord is one bundle this node wrote.
type bundleRecord struct {
	File    string    `json:"file"`
	Hash    string    `json:"hash"` // the token's, as the membership keeps it
	Addr    string    `json:"addr"`
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
}

var hashName = regexp.MustCompile(`^[0-9a-f]{64}\.json$`)

func readBundleRecords(p Paths) ([]bundleRecord, error) {
	entries, err := os.ReadDir(p.ClusterBundles())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []bundleRecord
	for _, e := range entries {
		if !hashName.MatchString(e.Name()) {
			continue
		}
		var r bundleRecord
		if err := readJSON(filepath.Join(p.ClusterBundles(), e.Name()), &r); err != nil {
			continue // a record half written, or removed meanwhile: the next sweep sees it whole
		}
		out = append(out, r)
	}
	return out, nil
}

// recordBundle adds a bundle this node wrote to its record.
func recordBundle(p Paths, sys *Sys, r bundleRecord) error {
	if err := sys.Dir(p.ClusterBundles(), 0o700, "", ""); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return sys.WriteFile(filepath.Join(p.ClusterBundles(), r.Hash+".json"), append(data, '\n'), 0o600, "", "")
}

// forgetBundle drops one bundle from the record.
func forgetBundle(p Paths, r bundleRecord) error {
	if err := os.Remove(filepath.Join(p.ClusterBundles(), r.Hash+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// bundleTokenHash reads the bundle at path and hashes its token; ok is
// false when the file is not there or is not a bundle.
func bundleTokenHash(path string) (hash string, ok bool) {
	f, err := os.Open(path) // #nosec G304 -- a join bundle in root's directory
	if err != nil {
		return "", false
	}
	defer f.Close()
	var b struct {
		Token string `json:"token"`
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil || json.Unmarshal(data, &b) != nil || b.Token == "" {
		return "", false
	}
	return cluster.TokenHash(b.Token), true
}

// SweepBundles deletes the bundles this node wrote that are done with
// and drops them from the record: cancelled (the membership says so),
// used (a node has its address), or expired. A bundle that is merely
// absent from m's joins is left: m may be a membership read before that
// bundle's join was written. It returns what it did, one line each.
func SweepBundles(p Paths, sys *Sys, m cluster.Membership, now time.Time) ([]string, error) {
	recs, err := readBundleRecords(p)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	var done []string
	for _, r := range recs {
		why := bundleDone(m, r, now)
		if why == "" {
			continue
		}
		h, ok := bundleTokenHash(r.File)
		switch {
		case !ok:
			// Gone already (the operator deleted it), or no longer a
			// bundle: nothing to do but forget it.
		case h != r.Hash:
			done = append(done, fmt.Sprintf("%s holds another bundle now; left alone", r.File))
		default:
			if err := os.Remove(r.File); err != nil && !errors.Is(err, os.ErrNotExist) {
				done = append(done, fmt.Sprintf("the bundle %s (%s) not deleted: %v", r.File, why, err))
				continue
			}
			done = append(done, fmt.Sprintf("the bundle %s deleted (%s, for %s)", r.File, why, r.Addr))
		}
		if err := forgetBundle(p, r); err != nil {
			return done, err
		}
	}
	return done, nil
}

// bundleDone says why a recorded bundle is done with, "" while it is not.
func bundleDone(m cluster.Membership, r bundleRecord, now time.Time) string {
	switch {
	case m.WasCancelled(r.Hash):
		return "cancelled"
	case m.FindJoinAt(r.Addr) == nil && nodeNamedAt(m, r.Addr) != "":
		return "used"
	case now.After(r.Expires):
		return "expired"
	}
	return ""
}

// sweepBundlesSoon is the sweep as ApplyMembership runs it. The root
// helper, which applies the reconciler's memberships, runs with
// ProtectHome, so it cannot see the bundles in root's home: when one is
// done with, the sweep runs in a transient unit of its own (`logline
// cluster bundle-sweep`), as the helper's jobs do; in a rehearsal, or
// without systemd-run, here.
func sweepBundlesSoon(p Paths, sys *Sys, m cluster.Membership) []string {
	recs, err := readBundleRecords(p)
	if err != nil {
		return []string{"the record of the bundles made here not read: " + err.Error()}
	}
	now := time.Now()
	due := 0
	for _, r := range recs {
		if bundleDone(m, r, now) != "" {
			due++
		}
	}
	if due == 0 {
		return nil
	}
	if !sys.Rehearsal {
		unit := "logline-bundle-sweep-" + strconv.FormatInt(now.UnixNano(), 36)
		if out, err := exec.Command("systemd-run", "--unit", unit, "--collect", "--quiet", "--", p.Host(p.Engine()), "cluster", "bundle-sweep").CombinedOutput(); err == nil { // #nosec G204 -- systemd-run with the engine's own binary and fixed arguments, without a shell
			return []string{fmt.Sprintf("%d bundle(s) made here done with: deleted by %s", due, unit)}
		} else {
			sys.Log.Warnf("systemd-run for the bundles' sweep: %v: %s; sweeping here", err, strings.TrimSpace(string(out)))
		}
	}
	done, err := SweepBundles(p, sys, m, now)
	if err != nil {
		done = append(done, "the bundles made here not swept: "+err.Error())
	}
	return done
}

// nodeNamedAt is the name of the node at addr, "" when none is.
func nodeNamedAt(m cluster.Membership, addr string) string {
	for _, n := range m.Nodes {
		if n.Addr == addr {
			return n.Name
		}
	}
	return ""
}

// absPath is path made absolute, or path when it cannot be.
func absPath(path string) string {
	if a, err := filepath.Abs(path); err == nil {
		return a
	}
	return path
}
