// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package dashboard

import (
	"fmt"
	"github.com/Wimanaconda/logline/internal/state"
	"slices"
	"sort"
	"sync"
	"time"
)

// Store keeps dashboards in dashboards.json under the data directory,
// like the inputs and the users; the design calls for SQLite once there
// are more object types to keep. Every call reads the file, so a change
// from another process (a restore) is seen at once.
type Store struct {
	st state.Store
	mu sync.Mutex
	// Now is the clock, replaceable in tests.
	Now func() time.Time
}

// Open opens or creates the data directory: the files backend.
func Open(dir string) (*Store, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, fmt.Errorf("creating data dir: %w", err)
	}
	return OpenStore(st), nil
}

// OpenStore opens the store on the documents in st.
func OpenStore(st state.Store) *Store { return &Store{st: st, Now: time.Now} }

// The documents.
const (
	dashboardsDoc = "dashboards.json"
	favoritesDoc  = "dashboard-favorites.json"
	homesDoc      = "dashboard-homes.json"
	embedsDoc     = "dashboard-embeds.json"
	reportsDoc    = "dashboard-reports.json"
)

func (s *Store) load() ([]Dashboard, error) {
	var all []Dashboard
	if err := state.Get(s.st, dashboardsDoc, &all); err != nil {
		return nil, err
	}
	return all, nil
}

func (s *Store) save(all []Dashboard) error {
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return state.Put(s.st, dashboardsDoc, all)
}

// List returns every dashboard, the built-ins with the tenant's, by
// title then id.
func (s *Store) List() ([]Dashboard, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return nil, err
	}
	all = append(all, Builtins()...)
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Title != all[j].Title {
			return all[i].Title < all[j].Title
		}
		return all[i].ID < all[j].ID
	})
	if all == nil {
		all = []Dashboard{}
	}
	return all, nil
}

// Get finds one dashboard by id, built-ins included.
func (s *Store) Get(id string) (Dashboard, error) {
	if d, ok := builtin(id); ok {
		return d, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Dashboard{}, err
	}
	for _, d := range all {
		if d.ID == id {
			return d, nil
		}
	}
	return Dashboard{}, ErrNotFound
}

// Create validates and saves a new dashboard. An empty id is made from the
// title, with a number appended when that id is taken; an id given
// explicitly must be free and outside the built-ins' namespace
// (ErrReserved), which Slug keeps out of too, so the built-ins are never
// among the taken ids.
func (s *Store) Create(d Dashboard) (Dashboard, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Dashboard{}, err
	}
	taken := map[string]bool{}
	for _, x := range all {
		taken[x.ID] = true
	}
	// Only the engine ships built-ins; a copy of one (Clone, an import of
	// its export) is the tenant's.
	d.Builtin, d.Reads = false, nil
	if d.ID == "" {
		base := Slug(d.Title, d.Owner)
		d.ID = base
		for n := 2; taken[d.ID]; n++ {
			d.ID = fmt.Sprintf("%s-%d", base, n)
		}
	} else if Reserved(d.ID) {
		return Dashboard{}, fmt.Errorf("id %q: %w", d.ID, ErrReserved)
	} else if taken[d.ID] {
		return Dashboard{}, ErrExists
	}
	if err := d.Validate(); err != nil {
		return Dashboard{}, err
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	d.CreatedAt, d.UpdatedAt = now, now
	if d.UpdatedBy == "" {
		d.UpdatedBy = d.Owner
	}
	if err := s.save(append(all, d)); err != nil {
		return Dashboard{}, err
	}
	return d, nil
}

// Update replaces a dashboard. The owner and the creation time are kept
// from the stored copy. With a non-zero version (the UpdatedAt the caller
// loaded), a dashboard that changed since is refused with ErrConflict.
func (s *Store) Update(d Dashboard, version time.Time) (Dashboard, error) {
	if _, ok := builtin(d.ID); ok {
		return Dashboard{}, ErrBuiltin
	}
	if Reserved(d.ID) {
		return Dashboard{}, fmt.Errorf("id %q: %w", d.ID, ErrReserved)
	}
	d.Builtin, d.Reads = false, nil
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Dashboard{}, err
	}
	for i, x := range all {
		if x.ID != d.ID {
			continue
		}
		if !version.IsZero() && !x.UpdatedAt.Equal(version) {
			return Dashboard{}, ErrConflict
		}
		d.Owner, d.CreatedAt = x.Owner, x.CreatedAt
		if err := d.Validate(); err != nil {
			return Dashboard{}, err
		}
		d.UpdatedAt = s.Now().UTC().Truncate(time.Millisecond)
		if d.UpdatedAt.Equal(x.UpdatedAt) {
			d.UpdatedAt = d.UpdatedAt.Add(time.Millisecond) // the version must move
		}
		all[i] = d
		if err := s.save(all); err != nil {
			return Dashboard{}, err
		}
		return d, nil
	}
	return Dashboard{}, ErrNotFound
}

// Delete removes a dashboard, and it from every account's favorites. The
// favorites go first: should that fail, the dashboard stays and the call
// fails whole, rather than leaving stars on a dashboard that is gone.
func (s *Store) Delete(id string) error {
	if _, ok := builtin(id); ok {
		return ErrBuiltin
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return err
	}
	kept := all[:0]
	found := false
	for _, x := range all {
		if x.ID == id {
			found = true
			continue
		}
		kept = append(kept, x)
	}
	if !found {
		return ErrNotFound
	}
	if err := s.forgetFavorite(id); err != nil {
		return err
	}
	if err := s.forgetHome(id); err != nil {
		return err
	}
	if err := s.forgetEmbeds(id); err != nil {
		return err
	}
	return s.save(kept)
}

// ---- favorites ----------------------------------------------------------------
// Each account's favorite dashboards, in dashboard-favorites.json beside
// the dashboards: account -> dashboard ids.

func (s *Store) loadFavorites() (map[string][]string, error) {
	fav := map[string][]string{}
	if err := state.Get(s.st, favoritesDoc, &fav); err != nil {
		return nil, err
	}
	if fav == nil {
		fav = map[string][]string{}
	}
	return fav, nil
}

// Favorites returns an account's favorite dashboard ids.
func (s *Store) Favorites(user string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fav, err := s.loadFavorites()
	if err != nil {
		return nil, err
	}
	return fav[user], nil
}

// SetFavorite marks or unmarks a dashboard as one of an account's
// favorites. The dashboard must exist.
func (s *Store) SetFavorite(user, id string, on bool) error {
	if _, err := s.Get(id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fav, err := s.loadFavorites()
	if err != nil {
		return err
	}
	ids := slices.DeleteFunc(slices.Clone(fav[user]), func(x string) bool { return x == id })
	if on {
		ids = append(ids, id)
		sort.Strings(ids)
	}
	if len(ids) == 0 {
		delete(fav, user)
	} else {
		fav[user] = ids
	}
	return state.Put(s.st, favoritesDoc, fav)
}

// forgetFavorite drops a dashboard from every account's favorites, when it
// is deleted; an account left with none leaves the file. The caller holds
// the lock.
func (s *Store) forgetFavorite(id string) error {
	fav, err := s.loadFavorites()
	if err != nil {
		return err
	}
	changed := false
	for user, ids := range fav {
		rest := slices.DeleteFunc(slices.Clone(ids), func(x string) bool { return x == id })
		if len(rest) == len(ids) {
			continue
		}
		changed = true
		if len(rest) == 0 {
			delete(fav, user)
		} else {
			fav[user] = rest
		}
	}
	if !changed {
		return nil
	}
	return state.Put(s.st, favoritesDoc, fav)
}

// ClearFavorites forgets an account's favorites and its home dashboard,
// when it is deleted.
func (s *Store) ClearFavorites(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fav, err := s.loadFavorites()
	if err != nil {
		return err
	}
	if _, ok := fav[user]; ok {
		delete(fav, user)
		if err := state.Put(s.st, favoritesDoc, fav); err != nil {
			return err
		}
	}
	homes, err := s.loadHomes()
	if err != nil {
		return err
	}
	if _, ok := homes[user]; !ok {
		return nil
	}
	delete(homes, user)
	return state.Put(s.st, homesDoc, homes)
}

// ---- home dashboards ------------------------------------------------------------
// Each account's home dashboard, in dashboard-homes.json beside the
// favorites: account -> dashboard id.

func (s *Store) loadHomes() (map[string]string, error) {
	homes := map[string]string{}
	if err := state.Get(s.st, homesDoc, &homes); err != nil {
		return nil, err
	}
	if homes == nil {
		homes = map[string]string{}
	}
	return homes, nil
}

// Home is an account's home dashboard id, "" when it has none.
func (s *Store) Home(user string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	homes, err := s.loadHomes()
	if err != nil {
		return "", err
	}
	return homes[user], nil
}

// SetHome makes a dashboard an account's home; "" clears it. The
// dashboard must exist.
func (s *Store) SetHome(user, id string) error {
	if id != "" {
		if _, err := s.Get(id); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	homes, err := s.loadHomes()
	if err != nil {
		return err
	}
	if id == "" {
		if _, ok := homes[user]; !ok {
			return nil
		}
		delete(homes, user)
	} else {
		homes[user] = id
	}
	return state.Put(s.st, homesDoc, homes)
}

// forgetHome drops a deleted dashboard as anyone's home. The caller
// holds the lock.
func (s *Store) forgetHome(id string) error {
	homes, err := s.loadHomes()
	if err != nil {
		return err
	}
	changed := false
	for user, h := range homes {
		if h == id {
			delete(homes, user)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return state.Put(s.st, homesDoc, homes)
}

// Replace writes the tenant's whole dashboard list, for a restore from
// the configuration history: each validated, built-in and reserved ids
// refused, the creation time and owner kept from the stored copy where
// there is one, the version moved, and the favorites of dashboards that
// are gone forgotten.
func (s *Store) Replace(all []Dashboard, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.load()
	if err != nil {
		return err
	}
	have := map[string]Dashboard{}
	for _, x := range cur {
		have[x.ID] = x
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	seen := map[string]bool{}
	for i := range all {
		d := &all[i]
		if _, ok := builtin(d.ID); ok {
			return fmt.Errorf("%s: %w", d.ID, ErrBuiltin)
		}
		if Reserved(d.ID) {
			return fmt.Errorf("id %q: %w", d.ID, ErrReserved)
		}
		if seen[d.ID] {
			return fmt.Errorf("dashboard %q twice", d.ID)
		}
		seen[d.ID] = true
		d.Builtin, d.Reads = false, nil
		if err := d.Validate(); err != nil {
			return fmt.Errorf("%s: %w", d.ID, err)
		}
		if x, ok := have[d.ID]; ok {
			d.Owner, d.CreatedAt = x.Owner, x.CreatedAt
		} else if d.CreatedAt.IsZero() {
			d.CreatedAt = now
		}
		if d.Owner == "" {
			d.Owner = by
		}
		d.UpdatedAt, d.UpdatedBy = now, by
	}
	for id := range have {
		if !seen[id] {
			if err := s.forgetFavorite(id); err != nil {
				return err
			}
			if err := s.forgetHome(id); err != nil {
				return err
			}
			if err := s.forgetEmbeds(id); err != nil {
				return err
			}
		}
	}
	return s.save(all)
}
