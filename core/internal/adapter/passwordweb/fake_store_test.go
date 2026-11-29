package passwordweb

import (
	"context"
	"sync"
	"time"

	"meshtransit.net/core/internal/adapter/meshpass"
)

// fakeStore records what the pages ask of the database.
type fakeStore struct {
	mu            sync.Mutex
	accounts      map[string]meshpass.LoginRecord // by normalized email
	links         map[string]fakeLink             // by token digest
	failures      map[string]int
	registrations []meshpass.RegistrationRequest
	resets        []meshpass.ResetRequest
	created       []meshpass.NewAccount
	resetHashes   []string
	codes         []meshpass.LoginCode
	rehashes      []string // pepper IDs of rehashed passwords
	completeErr   error
	readErr       error
	throttleErr   error
}

type fakeLink struct {
	purpose, email, normalized, accountID string
}

func newFakeStore() *fakeStore {
	return &fakeStore{accounts: map[string]meshpass.LoginRecord{}, links: map[string]fakeLink{},
		failures: map[string]int{}}
}

func (store *fakeStore) ReadLogin(_ context.Context, normalized string) (meshpass.LoginRecord, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.readErr != nil {
		return meshpass.LoginRecord{}, false, store.readErr
	}
	record, ok := store.accounts[normalized]
	return record, ok, nil
}

func (store *fakeStore) ReadEmailToken(_ context.Context, digest []byte, purpose string, _ time.Time) (
	meshpass.EmailLink, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	link, ok := store.links[string(digest)]
	if !ok || link.purpose != purpose {
		return meshpass.EmailLink{}, false, nil
	}
	return meshpass.EmailLink{Email: link.email, Normalized: link.normalized, AccountID: link.accountID}, true, nil
}

func (store *fakeStore) ThrottleHit(_ context.Context, key []byte, _ time.Time) (int, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.throttleErr != nil {
		return 0, store.throttleErr
	}
	store.failures[string(key)]++
	return store.failures[string(key)], nil
}

func (store *fakeStore) ThrottleForgive(_ context.Context, key []byte, _ time.Time) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.failures[string(key)] > 0 {
		store.failures[string(key)]--
	}
	return nil
}

func (store *fakeStore) ThrottleClear(_ context.Context, key []byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	delete(store.failures, string(key))
	return nil
}

func (store *fakeStore) IssueLoginCode(_ context.Context, code meshpass.LoginCode, _ string, _ time.Time) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.codes = append(store.codes, code)
	return nil
}

func (store *fakeStore) UpdatePasswordHash(_ context.Context, _, _, replacement, pepperID string, _ time.Time) (
	bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.rehashes = append(store.rehashes, pepperID+" "+replacement)
	return true, nil
}

func (store *fakeStore) RequestRegistration(_ context.Context, request meshpass.RegistrationRequest) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.registrations = append(store.registrations, request)
	return nil
}

func (store *fakeStore) CompleteRegistration(_ context.Context, digest []byte, _ time.Time,
	account meshpass.NewAccount) (meshpass.Registered, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.completeErr != nil {
		return meshpass.Registered{}, store.completeErr
	}
	delete(store.links, string(digest))
	store.created = append(store.created, account)
	return meshpass.Registered{ID: account.ID}, nil
}

func (store *fakeStore) RequestReset(_ context.Context, request meshpass.ResetRequest) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.resets = append(store.resets, request)
	return nil
}

func (store *fakeStore) CompleteReset(_ context.Context, digest []byte, accountID string, _ time.Time,
	passwordHash, _ string, _ time.Time) (string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.completeErr != nil {
		return "", store.completeErr
	}
	if link := store.links[string(digest)]; link.accountID != accountID {
		return "", meshpass.ErrLinkInvalid
	}
	delete(store.links, string(digest))
	store.resetHashes = append(store.resetHashes, passwordHash)
	return accountID, nil
}

type fakeTurnstile struct{ pass bool }

func (turnstile fakeTurnstile) Verify(_ context.Context, answer string) (bool, error) {
	return turnstile.pass && answer == "ok", nil
}
