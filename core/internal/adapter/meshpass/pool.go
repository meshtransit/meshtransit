package meshpass

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrPool reports pool options that cannot be used or a pool that cannot be
// built.
var ErrPool = errors.New("meshpass pool")

const (
	maximumPoolConnections = 16
	// poolStatementTimeout bounds every call: the functions touch a handful
	// of rows each.
	poolStatementTimeout = "5s"
	poolApplicationName  = "meshcore-identity-password"
)

// PoolOptions is the broker's runtime connection to the identity database.
type PoolOptions struct {
	Address        string
	Database       string
	User           string
	Password       string
	CAPEM          []byte
	MaxConnections int32
	ConnectTimeout time.Duration
}

// OpenPool builds a lazy, bounded, TLS-only pool (SCRAM, verified server
// name, no fallbacks) for the password store. Nothing connects until first
// use.
func OpenPool(ctx context.Context, options PoolOptions) (*pgxpool.Pool, error) {
	host, portValue, err := net.SplitHostPort(options.Address)
	port, portErr := strconv.ParseUint(portValue, 10, 16)
	if ctx == nil || err != nil || portErr != nil || port == 0 || host == "" || options.Database == "" ||
		options.User == "" || options.Password == "" || options.MaxConnections <= 0 ||
		options.MaxConnections > maximumPoolConnections || options.ConnectTimeout <= 0 {
		return nil, ErrPool
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(options.CAPEM) {
		return nil, ErrPool
	}
	config, err := pgxpool.ParseConfig(
		"host=localhost port=5432 user=placeholder dbname=placeholder sslmode=disable target_session_attrs=read-write")
	if err != nil {
		return nil, errors.Join(ErrPool, err)
	}
	connection := config.ConnConfig
	connection.Host, connection.Port = host, uint16(port)
	connection.Database, connection.User, connection.Password = options.Database, options.User, options.Password
	connection.ConnectTimeout = options.ConnectTimeout
	connection.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootCAs, ServerName: host}
	connection.Fallbacks = nil
	connection.RequireAuth = "scram-sha-256"
	connection.RuntimeParams["application_name"] = poolApplicationName
	connection.RuntimeParams["statement_timeout"] = poolStatementTimeout
	config.MaxConns = options.MaxConnections
	config.MaxConnIdleTime = time.Minute
	config.MaxConnLifetime = 10 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errors.Join(ErrPool, err)
	}
	return pool, nil
}
