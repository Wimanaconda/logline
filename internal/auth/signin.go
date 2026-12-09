// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

// The limits on sign-ins (#413): how many passwords are hashed at once,
// and the lockout table, which has its own lock so that neither a flood
// of sign-ins nor the hashing they need ever holds the store's lock that
// every signed-in request takes.

import (
	"errors"
	"net"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/hostmem"
)

// ErrBusy is a sign-in, a password change or an LDAP bind that waited
// HashWait for a slot and got none: the engine is checking as many
// passwords as the host has room for. The server answers 503 with
// Retry-After; nothing is counted against the account or the address.
var ErrBusy = errors.New("too many sign-ins are being checked at once; try again in a few seconds")

// HashWait is how long a sign-in waits for a hashing slot before ErrBusy.
const HashWait = 5 * time.Second

// argonBytes is the memory one Argon2id hash takes (argonMemory KiB).
const argonBytes = argonMemory << 10

// HashSlots is how many passwords the engine hashes at once: one per
// eight CPUs the engine may use (a hash runs its four lanes at once, so
// a flood of sign-ins takes at most half the CPUs and the signed-in
// accounts' requests, searches and ingestion keep the rest), no more
// than the host's memory holds at 64 MiB a hash, and at least two.
func HashSlots() int {
	return hashSlots(runtime.GOMAXPROCS(0), hostmem.Total())
}

func hashSlots(cpus int, mem int64) int {
	n := cpus / (2 * argonThreads)
	if mem > 0 {
		n = min(n, int(mem/argonBytes))
	}
	return max(n, 2)
}

// gate is a counting semaphore with a bounded wait.
type gate struct{ slots chan struct{} }

func newGate(n int) *gate { return &gate{slots: make(chan struct{}, max(n, 1))} }

// enter takes a slot, waiting at most wait; the release func gives it
// back.
func (g *gate) enter(wait time.Duration) (release func(), err error) {
	select {
	case g.slots <- struct{}{}:
		return g.leave, nil
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case g.slots <- struct{}{}:
		return g.leave, nil
	case <-t.C:
		return nil, ErrBusy
	}
}

func (g *gate) leave() { <-g.slots }

// The gates are the host's, shared by every store in the process:
// hashing takes CPU and memory whatever store asks. LDAP binds have
// their own, so a slow directory never takes the local accounts' slots.
// hashWait is a variable for the tests.
var (
	hashGate = newGate(HashSlots())
	bindGate = newGate(HashSlots())
	hashWait = HashWait
	// verify is VerifyPassword, replaceable in the tests to hold a
	// sign-in inside its hashing for as long as they like.
	verify = VerifyPassword
)

// hashPassword is HashPassword through a hashing slot.
func hashPassword(password string) (string, error) {
	release, err := hashGate.enter(hashWait)
	if err != nil {
		return "", err
	}
	defer release()
	return HashPassword(password)
}

// verifyPassword is VerifyPassword through a hashing slot.
func verifyPassword(hash, password string) (bool, error) {
	release, err := hashGate.enter(hashWait)
	if err != nil {
		return false, err
	}
	defer release()
	return verify(hash, password), nil
}

// EnterBind takes a slot for an LDAP bind, waiting at most HashWait;
// ErrBusy when none frees up. The caller runs release when the bind is
// done.
func EnterBind() (release func(), err error) { return bindGate.enter(hashWait) }

// ---- the lockout table ------------------------------------------------------

const (
	// maxFailureKeys bounds the table: past it the oldest entries whose
	// lock is over go first, then the least recently failed.
	maxFailureKeys = 100_000
	// failureMemory: a key with no failure for a day and no lock in
	// force starts counting again from nothing.
	failureMemory = 24 * time.Hour
	// sourceLockMax and accountLockMax cap the locks. An address (or an
	// IPv6 /64) doubles to an hour; an account grows by the base for each
	// failure to a quarter of an hour, so that addresses an attacker
	// spreads over cannot keep the real owner out for long.
	sourceLockMax  = time.Hour
	accountLockMax = 15 * time.Minute
	// knownFor and knownPerAccount: an address an account signed in from
	// in the last 30 days is known to it and is not held by the account's
	// lock (only by its own), up to 16 of them per account.
	knownFor        = 30 * 24 * time.Hour
	knownPerAccount = 16
)

type failure struct {
	count int
	until time.Time // locked until then; zero when not locked
	last  time.Time // the last failure
	// stamp is, for an account's key, its password hash when the
	// failure was counted: a new password (logline users passwd on the
	// host) lifts the account's lock.
	stamp string
}

// lockouts is the table of failed sign-ins, under its own lock.
type lockouts struct {
	mu    sync.Mutex
	m     map[string]*failure
	known map[string]map[string]time.Time // account -> source -> last sign-in
	max   int                             // the cap, maxFailureKeys outside tests
}

func newLockouts() *lockouts {
	return &lockouts{m: map[string]*failure{}, known: map[string]map[string]time.Time{}, max: maxFailureKeys}
}

// SourceKey is the client an address counts as for the limits on
// sign-ins and SSO flows: the address itself, and for IPv6 its /64,
// which a single client usually holds whole.
func SourceKey(ip string) string {
	addr := net.ParseIP(strings.TrimSpace(ip))
	if addr == nil || addr.To4() != nil {
		return ip
	}
	return addr.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// sourceKeys are the table's keys for a client address: the address,
// and its /64 when it is IPv6; none for no address (the command line).
func sourceKeys(ip string) []string {
	if ip == "" {
		return nil
	}
	keys := []string{"ip:" + ip}
	if k := SourceKey(ip); k != ip {
		keys = append(keys, "net:"+k)
	}
	return keys
}

func accountKey(name string) string { return "u:" + name }

// lockedUntil is when the account or the address may try again; zero
// when neither is locked now.
func (l *lockouts) lockedUntil(name, stamp, ip string, now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	var latest time.Time
	for _, k := range sourceKeys(ip) {
		if f := l.m[k]; f != nil && f.until.After(now) && f.until.After(latest) {
			latest = f.until
		}
	}
	if name == "" {
		return latest
	}
	f := l.m[accountKey(name)]
	if f == nil {
		return latest
	}
	if f.stamp != stamp {
		// The password changed since: the account's lock is lifted.
		delete(l.m, accountKey(name))
		return latest
	}
	if f.until.After(now) && f.until.After(latest) && !l.isKnown(name, ip, now) {
		latest = f.until
	}
	return latest
}

func (l *lockouts) locked(name, stamp, ip string, now time.Time) bool {
	return !l.lockedUntil(name, stamp, ip, now).IsZero()
}

// isKnown reports whether the account signed in from the address's
// source lately. Lock held.
func (l *lockouts) isKnown(name, ip string, now time.Time) bool {
	t, ok := l.known[name][SourceKey(ip)]
	return ok && now.Sub(t) < knownFor
}

// fail counts a failed sign-in against the account and the address.
func (l *lockouts) fail(name, stamp, ip string, now time.Time, maxFailures int, base time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range sourceKeys(ip) {
		f := l.bump(k, now, maxFailures)
		if f.count >= maxFailures {
			// 1, 2, 4, 8 ... minutes, capped at an hour.
			mult := time.Duration(1) << uint(min(f.count-maxFailures, 6))
			f.until = now.Add(min(base*mult, sourceLockMax))
		}
	}
	if name == "" {
		return
	}
	k := accountKey(name)
	if f := l.m[k]; f != nil && f.stamp != stamp {
		delete(l.m, k)
	}
	f := l.bump(k, now, maxFailures)
	f.stamp = stamp
	if f.count >= maxFailures {
		// 1, 2, 3 ... minutes, capped at a quarter of an hour.
		f.until = now.Add(min(base*time.Duration(f.count-maxFailures+1), accountLockMax))
	}
}

// bump counts one failure on a key, making room first when the table is
// full. Lock held.
func (l *lockouts) bump(key string, now time.Time, maxFailures int) *failure {
	f := l.m[key]
	if f == nil {
		if len(l.m) >= l.max {
			l.evict(now)
		}
		f = &failure{}
		l.m[key] = f
	} else if !f.until.After(now) && now.Sub(f.last) > failureMemory {
		*f = failure{stamp: f.stamp}
	}
	f.count++
	f.last = now
	return f
}

// evict brings the table down to nine tenths of its cap: the entries
// whose lock is over (or never was) go first, oldest failure first,
// then the locked ones that failed least recently. Lock held.
func (l *lockouts) evict(now time.Time) {
	type entry struct {
		key    string
		active bool
		last   time.Time
	}
	all := make([]entry, 0, len(l.m))
	for k, f := range l.m {
		all = append(all, entry{k, f.until.After(now), f.last})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].active != all[j].active {
			return !all[i].active
		}
		return all[i].last.Before(all[j].last)
	})
	keep := l.max * 9 / 10
	for _, e := range all[:max(len(all)-keep, 0)] {
		delete(l.m, e.key)
	}
}

// succeed clears the account's and the address's failures and remembers
// the address as known to the account.
func (l *lockouts) succeed(name, ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range sourceKeys(ip) {
		delete(l.m, k)
	}
	delete(l.m, accountKey(name))
	if ip == "" {
		return
	}
	k := l.known[name]
	if k == nil {
		k = map[string]time.Time{}
		l.known[name] = k
	}
	k[SourceKey(ip)] = now
	for len(k) > knownPerAccount {
		oldest, when := "", now
		for src, t := range k {
			if !t.After(when) {
				oldest, when = src, t
			}
		}
		delete(k, oldest)
	}
}

// size is how many keys the table holds, for the tests.
func (l *lockouts) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// forgetAccount drops an account's known addresses, when it is deleted.
func (l *lockouts) forgetAccount(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.known, name)
	delete(l.m, accountKey(name))
}
