//go:build dexbroker

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"meshtransit.net/core/internal/adapter/dexbroker"
	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/adapter/passwordweb"
	"meshtransit.net/core/internal/adapter/turnstile"
	"meshtransit.net/core/internal/domain/identity/password"
	"meshtransit.net/core/internal/platform/config"
)

// The email-and-password sign-in of the identity broker (design §16): its
// pages, served by the broker's listener, and the code store the Dex
// connector spends from, both over the identity database's runtime role.

// maximumPasswordConnections caps the password store's share of the
// identity database connections.
const maximumPasswordConnections = 4

var errPasswordComposition = errors.New("password sign-in composition")

// passwordComposition is what the broker adds for password sign-in; the zero
// value means none.
type passwordComposition struct {
	pages  http.Handler
	codes  dexbroker.PasswordCodes
	mail   *passwordweb.MailWorker
	events *passwordweb.EventWorker
}

func composePasswordSignIn(
	ctx context.Context,
	identity config.IdentityConfig,
	connections int32,
	resources *resourceOwner,
	logger *slog.Logger,
) (passwordComposition, error) {
	connector := identity.PasswordConnector
	if connector == nil {
		return passwordComposition{}, nil
	}
	sender, err := composePasswordMailer(identity.Mail)
	if err != nil {
		return passwordComposition{}, errors.Join(errPasswordComposition, err)
	}
	options, err := passwordPageOptions(identity, connector, logger)
	if err != nil {
		return passwordComposition{}, err
	}
	store, err := openPasswordStore(ctx, identity.PostgreSQL, connections, resources)
	if err != nil {
		clearPasswordOptions(options)
		return passwordComposition{}, err
	}
	options.Store = store
	pages, err := passwordweb.NewHandler(options)
	if err != nil {
		clearPasswordOptions(options)
		return passwordComposition{}, errors.Join(errPasswordComposition, err)
	}
	mail, err := passwordweb.NewMailWorker(passwordweb.MailWorkerOptions{Issuer: identity.Issuer,
		MailKey: options.Keys.Mail, DigestKey: options.Keys.Digest, Store: store, Sender: sender, Logger: logger,
		Now: time.Now})
	if err != nil {
		clearPasswordOptions(options)
		return passwordComposition{}, errors.Join(errPasswordComposition, err)
	}
	events, err := composeCredentialEventWorker(identity, store, logger)
	if err != nil {
		clearPasswordOptions(options)
		return passwordComposition{}, err
	}
	return passwordComposition{pages: pages, codes: passwordCodes{store: store, digestKey: options.Keys.Digest},
		mail: mail, events: events}, nil
}

// composeCredentialEventWorker builds the worker that tells Core about
// password changes; its client talks to Core directly (no proxy).
func composeCredentialEventWorker(identity config.IdentityConfig, store *meshpass.Store, logger *slog.Logger) (
	*passwordweb.EventWorker, error) {
	settings := identity.CoreEvents
	if settings == nil {
		return nil, errPasswordComposition
	}
	key, err := readPasswordKey(settings.KeyFile)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		MaxResponseHeaderBytes: 16 * 1024, MaxIdleConns: 2},
		// Never resend the signed request elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	worker, err := passwordweb.NewEventWorker(passwordweb.EventWorkerOptions{CoreURL: settings.URL,
		Deployment: settings.Deployment, KeyID: settings.KeyID, Key: key, ConnectorID: identity.PasswordConnector.ID,
		Store: store, Client: client, Logger: logger, Now: time.Now})
	if err != nil {
		clear(key)
		return nil, errors.Join(errPasswordComposition, err)
	}
	return worker, nil
}

// passwordServiceOptions maps the connector onto the Dex service, every
// security setting included (they join the approved fingerprint).
func passwordServiceOptions(connector *config.IdentityPasswordConnectorConfig) *dexbroker.PasswordConnectorOptions {
	if connector == nil {
		return nil
	}
	peppers := make([]dexbroker.PasswordPepperOptions, 0, len(connector.Peppers))
	for _, pepper := range connector.Peppers {
		peppers = append(peppers, dexbroker.PasswordPepperOptions{ID: pepper.ID, File: pepper.File})
	}
	options := &dexbroker.PasswordConnectorOptions{
		ID: connector.ID, DisplayName: connector.DisplayName, Generation: connector.Generation,
		Registration: connector.Registration, MinimumLength: connector.MinimumLength, Peppers: peppers,
		ActivePepper: connector.ActivePepper, CSRFKeyFile: connector.CSRFKeyFile,
		DigestKeyFile: connector.DigestKeyFile, MailKeyFile: connector.MailKeyFile,
	}
	if connector.Turnstile != nil {
		options.TurnstileSiteKey = connector.Turnstile.SiteKey
		options.TurnstileSecretFile = connector.Turnstile.SecretFile
	}
	return options
}

// passwordPageOptions reads the connector's secrets into the page options
// (all but the store).
func passwordPageOptions(identity config.IdentityConfig, connector *config.IdentityPasswordConnectorConfig,
	logger *slog.Logger) (passwordweb.Options, error) {
	peppers, err := readPasswordPeppers(connector)
	if err != nil {
		return passwordweb.Options{}, err
	}
	keys, err := readPasswordKeys(connector)
	if err != nil {
		clearPeppers(peppers)
		return passwordweb.Options{}, err
	}
	options := passwordweb.Options{
		Issuer: identity.Issuer, ConnectorID: connector.ID, Keys: keys, Peppers: peppers,
		ActivePepper: connector.ActivePepper,
		Policy:       password.Policy{MinimumLength: connector.MinimumLength, Breached: commonListOnly{}},
		Registration: connector.Registration, Now: time.Now, Logger: logger,
		SignupURL: consoleSignupURL(identity.Clients, connector.ID),
	}
	if connector.Turnstile != nil {
		verifier, err := passwordTurnstile(identity.Issuer, connector.Turnstile)
		if err != nil {
			keys.Clear()
			clearPeppers(peppers)
			return passwordweb.Options{}, err
		}
		options.Turnstile, options.SiteKey = verifier, connector.Turnstile.SiteKey
	}
	return options, nil
}

func readPasswordPeppers(connector *config.IdentityPasswordConnectorConfig) (map[string]*password.Pepper, error) {
	peppers := make(map[string]*password.Pepper, len(connector.Peppers))
	for _, entry := range connector.Peppers {
		key, err := readPasswordKey(entry.File)
		if err != nil {
			clearPeppers(peppers)
			return nil, err
		}
		pepper, err := password.NewPepper(entry.ID, key)
		clear(key)
		if err != nil {
			clearPeppers(peppers)
			return nil, errors.Join(errPasswordComposition, err)
		}
		peppers[entry.ID] = pepper
	}
	return peppers, nil
}

func readPasswordKeys(connector *config.IdentityPasswordConnectorConfig) (passwordweb.Keys, error) {
	keys := make([][]byte, 0, 3)
	for _, file := range []config.SecretFile{connector.CSRFKeyFile, connector.DigestKeyFile, connector.MailKeyFile} {
		key, err := readPasswordKey(file)
		if err != nil {
			for _, read := range keys {
				clear(read)
			}
			return passwordweb.Keys{}, err
		}
		keys = append(keys, key)
	}
	return passwordweb.Keys{CSRF: keys[0], Digest: keys[1], Mail: keys[2]}, nil
}

// readPasswordKey reads one key file: 32 random bytes in standard base64.
// The decoded key is cleared by its owner; the base64 text read from the
// file is a Go string and cannot be wiped (as the database password and
// the Turnstile secret read here).
func readPasswordKey(file config.SecretFile) ([]byte, error) {
	encoded, err := file.Read()
	if err != nil {
		return nil, withCause(errPasswordComposition, errStartupFilesUnreadable)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errPasswordComposition
	}
	return key, nil
}

func passwordTurnstile(issuer string, settings *config.IdentityTurnstileConfig) (*turnstile.Verifier, error) {
	secret, err := settings.SecretFile.Read()
	if err != nil {
		return nil, withCause(errPasswordComposition, errStartupFilesUnreadable)
	}
	parsed, err := url.Parse(issuer)
	if err != nil {
		return nil, errPasswordComposition
	}
	verifier, err := turnstile.New(secret, parsed.Hostname(), nil)
	if err != nil {
		return nil, errors.Join(errPasswordComposition, err)
	}
	return verifier, nil
}

// openPasswordStore opens the password store's own small pool on the
// identity database, as the broker's runtime role.
func openPasswordStore(ctx context.Context, postgres config.IdentityPostgreSQLConfig, connections int32,
	resources *resourceOwner) (*meshpass.Store, error) {
	secret, err := postgres.RuntimePasswordFile.Read()
	if err != nil {
		return nil, withCause(errPasswordComposition, errStartupFilesUnreadable)
	}
	caPEM, err := postgres.CAFile.Read()
	if err != nil {
		return nil, withCause(errPasswordComposition, errStartupFilesUnreadable)
	}
	pool, err := meshpass.OpenPool(ctx, meshpass.PoolOptions{
		Address: postgres.Address, Database: postgres.Database, User: postgres.RuntimeUser, Password: secret,
		CAPEM: caPEM, MaxConnections: connections, ConnectTimeout: postgres.ConnectTimeout,
	})
	if err != nil {
		return nil, withCause(errPasswordComposition, errStartupIdentityDatabaseSettings, err)
	}
	if err := resources.Add("identity-password-postgresql", func(context.Context) error {
		pool.Close()
		return nil
	}); err != nil {
		pool.Close()
		return nil, errors.Join(errPasswordComposition, err)
	}
	store, err := meshpass.NewStore(pool)
	if err != nil {
		return nil, errors.Join(errPasswordComposition, err)
	}
	return store, nil
}

// clearPasswordOptions wipes the keys read for pages that will not run.
func clearPasswordOptions(options passwordweb.Options) {
	options.Keys.Clear()
	clearPeppers(options.Peppers)
}

func clearPeppers(peppers map[string]*password.Pepper) {
	for _, pepper := range peppers {
		pepper.Clear()
	}
}

// passwordCodes lets the Dex connector spend login codes from the store.
type passwordCodes struct {
	store     *meshpass.Store
	digestKey []byte
}

func (codes passwordCodes) ConsumeLoginCode(ctx context.Context, code dexbroker.PasswordCode, now time.Time) (
	dexbroker.PasswordIdentity, bool, error) {
	codeDigest, bindingDigest, err := passwordweb.LoginCodeDigests(codes.digestKey, code.Code, code.Binding)
	if err != nil {
		return dexbroker.PasswordIdentity{}, false, nil
	}
	identity, ok, err := codes.store.ConsumeLoginCode(ctx, meshpass.LoginCode{
		Digest: codeDigest, AuthRequest: code.AuthRequest, ConnectorID: code.ConnectorID,
		BindingDigest: bindingDigest,
	}, now)
	if err != nil || !ok {
		return dexbroker.PasswordIdentity{}, false, err
	}
	return dexbroker.PasswordIdentity{ID: identity.ID, Email: identity.Email, DisplayName: identity.DisplayName},
		true, nil
}

// commonListOnly adds no breached list to the built-in common passwords
// (the offline list and HIBP are not built yet: TD-SEC-117).
type commonListOnly struct{}

func (commonListOnly) Contains([]byte) bool { return false }

// consoleSignupURL is the Console sign-up page for this connector: the
// origin of Core's own client redirect URI (the Console edge serves both),
// or empty when there is not exactly one https client.
func consoleSignupURL(clients []config.IdentityClientConfig, connectorID string) string {
	if len(clients) != 1 {
		return ""
	}
	redirect, err := url.Parse(clients[0].RedirectURI)
	if err != nil || redirect.Scheme != "https" || redirect.Host == "" {
		return ""
	}
	signup := url.URL{Scheme: "https", Host: redirect.Host, Path: "/signup"}
	signup.RawQuery = url.Values{"connector": {connectorID}}.Encode()
	return signup.String()
}
