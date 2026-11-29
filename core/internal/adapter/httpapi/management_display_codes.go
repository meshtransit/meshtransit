package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"meshtransit.net/core/internal/domain/publicid"
)

// TenantDisplayCodes resolves the 12-digit Workspace and Network IDs people
// see (schema 334); found is false for an unknown code.
type TenantDisplayCodes interface {
	Resolve(ctx context.Context, kind, code string) (publicid.ID, bool, error)
}

const (
	maxKnownDisplayCodes   = 65536
	maxMissingDisplayCodes = 4096
	missingDisplayCodeTTL  = time.Minute
	// A lookup runs before authentication and the rate limits: at most a
	// few at once, each briefly, so a flood of codes cannot hold the pool.
	maxDisplayCodeLookups = 4
	displayCodeLookupTime = 2 * time.Second
	// unknownTenantID stands for a code no tenant has: the request then
	// routes, authenticates and is refused like any tenant the caller may
	// not see, so a code's existence shows nowhere.
	unknownTenantID = "01890000-0000-7000-8000-000000000000"
)

var (
	errDisplayCodeLookup = errors.New("httpapi: tenant display code lookup failed")
	errDisplayCodeBusy   = errors.New("httpapi: too many tenant display code lookups")
	displayCodeMethods   = map[string]bool{http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
		http.MethodPatch: true, http.MethodDelete: true}
)

// displayCodeTranslator rewrites a bearer request naming a Workspace or
// Network by its 12-digit ID to the tenant's public ID before routing (owner
// 2026-11-29: people only ever use the 12-digit IDs). Every authority check
// runs after it unchanged; an unknown code becomes unknownTenantID. Codes
// never change, so known ones are cached; unknown ones for a minute.
type displayCodeTranslator struct {
	store   TenantDisplayCodes
	now     func() time.Time
	lookups chan struct{}
	group   singleflight.Group
	mu      sync.Mutex
	known   map[string]publicid.ID
	missing map[string]time.Time
}

func newDisplayCodeTranslator(store TenantDisplayCodes) *displayCodeTranslator {
	return &displayCodeTranslator{store: store, now: time.Now, lookups: make(chan struct{}, maxDisplayCodeLookups),
		known: make(map[string]publicid.ID), missing: make(map[string]time.Time)}
}

func isDisplayCode(segment string) bool {
	if len(segment) != 12 {
		return false
	}
	for index := range len(segment) {
		if segment[index] < '0' || segment[index] > '9' {
			return false
		}
	}
	return true
}

// translate returns the request with its 12-digit Workspace and Network
// segments replaced, or the request itself. Only a request carrying a bearer
// credential is looked up, so an anonymous caller costs no database read.
func (translator *displayCodeTranslator) translate(request *http.Request) (*http.Request, error) {
	if translator == nil || request == nil || request.URL == nil || request.URL.RawPath != "" ||
		!displayCodeMethods[request.Method] || !strings.HasPrefix(request.Header.Get("Authorization"), "Bearer ") {
		return request, nil
	}
	segments := strings.Split(strings.TrimPrefix(request.URL.Path, "/"), "/")
	if len(segments) < 4 || segments[0] != "api" || segments[1] != "v1" || segments[2] != "workspaces" {
		return request, nil
	}
	changed := false
	for _, slot := range []struct {
		index int
		kind  string
	}{{3, "workspace"}, {5, "network"}} {
		if len(segments) <= slot.index || !isDisplayCode(segments[slot.index]) ||
			(slot.kind == "network" && segments[4] != "networks") {
			continue
		}
		id, found, err := translator.resolve(request.Context(), slot.kind, segments[slot.index])
		if err != nil {
			return nil, err
		}
		segments[slot.index], changed = unknownTenantID, true
		if found {
			segments[slot.index] = id.String()
		}
	}
	if !changed {
		return request, nil
	}
	translated := request.Clone(request.Context())
	translated.URL.Path = "/" + strings.Join(segments, "/")
	return translated, nil
}

func (translator *displayCodeTranslator) resolve(ctx context.Context, kind, code string) (publicid.ID, bool, error) {
	key := kind + ":" + code
	translator.mu.Lock()
	if id, ok := translator.known[key]; ok {
		translator.mu.Unlock()
		return id, true, nil
	}
	if until, ok := translator.missing[key]; ok && translator.now().Before(until) {
		translator.mu.Unlock()
		return publicid.ID{}, false, nil
	}
	translator.mu.Unlock()
	id, found, err := translator.lookup(ctx, key, kind, code)
	if err != nil {
		return publicid.ID{}, false, err
	}
	translator.mu.Lock()
	defer translator.mu.Unlock()
	if found {
		if len(translator.known) >= maxKnownDisplayCodes {
			clear(translator.known)
		}
		translator.known[key] = id
		return id, true, nil
	}
	if len(translator.missing) >= maxMissingDisplayCodes {
		clear(translator.missing)
	}
	translator.missing[key] = translator.now().Add(missingDisplayCodeTTL)
	return publicid.ID{}, false, nil
}

// lookup reads the store once per code at a time, within the bound on
// concurrent lookups and their time.
func (translator *displayCodeTranslator) lookup(ctx context.Context, key, kind, code string) (publicid.ID, bool, error) {
	type answer struct {
		id    publicid.ID
		found bool
	}
	value, err, _ := translator.group.Do(key, func() (any, error) {
		select {
		case translator.lookups <- struct{}{}:
			defer func() { <-translator.lookups }()
		default:
			return nil, errDisplayCodeBusy
		}
		bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), displayCodeLookupTime)
		defer cancel()
		id, found, err := translator.store.Resolve(bounded, kind, code)
		if err != nil {
			return nil, errors.Join(errDisplayCodeLookup, err)
		}
		return answer{id, found}, nil
	})
	if err != nil {
		return publicid.ID{}, false, err
	}
	resolved, _ := value.(answer)
	return resolved.id, resolved.found, nil
}
