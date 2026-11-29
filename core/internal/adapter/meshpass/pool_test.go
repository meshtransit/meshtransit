package meshpass

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestOpenPoolRefusesUnsafeOptions(t *testing.T) {
	t.Parallel()
	valid := PoolOptions{Address: "db.example.test:5432", Database: "identity", User: "mesh_identity_runtime",
		Password: "secret", CAPEM: testCAPEM(t), MaxConnections: 4, ConnectTimeout: time.Second}
	pool, err := OpenPool(context.Background(), valid)
	if err != nil {
		t.Fatalf("valid options refused: %v", err)
	}
	connection := pool.Config().ConnConfig
	if connection.TLSConfig == nil || connection.TLSConfig.ServerName != "db.example.test" ||
		connection.TLSConfig.InsecureSkipVerify || connection.RequireAuth != "scram-sha-256" ||
		len(connection.Fallbacks) != 0 || connection.RuntimeParams["statement_timeout"] != poolStatementTimeout ||
		connection.RuntimeParams["application_name"] != poolApplicationName || pool.Config().MaxConns != 4 {
		t.Fatalf("pool settings: %+v", connection)
	}
	pool.Close()
	cases := map[string]func(*PoolOptions){
		"no port":           func(o *PoolOptions) { o.Address = "db.example.test" },
		"port zero":         func(o *PoolOptions) { o.Address = "db.example.test:0" },
		"no database":       func(o *PoolOptions) { o.Database = "" },
		"no user":           func(o *PoolOptions) { o.User = "" },
		"no password":       func(o *PoolOptions) { o.Password = "" },
		"no connections":    func(o *PoolOptions) { o.MaxConnections = 0 },
		"too many":          func(o *PoolOptions) { o.MaxConnections = maximumPoolConnections + 1 },
		"no connect budget": func(o *PoolOptions) { o.ConnectTimeout = 0 },
		"no CA":             func(o *PoolOptions) { o.CAPEM = []byte("not a certificate") },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := valid
			change(&options)
			if pool, err := OpenPool(context.Background(), options); err == nil {
				pool.Close()
				t.Fatal("accepted")
			}
		})
	}
}
