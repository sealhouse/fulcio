// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package config

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const clusterIssuer = "https://kubernetes.default.svc.cluster.local"

// fakeAPIServer serves a cluster's issuer discovery and keys the way
// kube-apiserver does.  It serves to a caller with the current token,
// and advertises a jwks_uri that is not the API server.
type fakeAPIServer struct {
	*httptest.Server
	issuer string

	mu    sync.Mutex
	cert  tls.Certificate
	token string
	keys  []jose.JSONWebKey
	// denied counts requests without the current token.
	denied int
	// requests counts every request.
	requests int
}

func newFakeAPIServer(t *testing.T, issuer string) *fakeAPIServer {
	t.Helper()
	s := &fakeAPIServer{issuer: issuer}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests++
		if r.Header.Get("Authorization") != "Bearer "+s.token {
			s.denied++
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                s.issuer,
				"jwks_uri":                              "https://172.18.0.3:6443/openid/v1/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/openid/v1/jwks":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: s.keys})
		default:
			http.NotFound(w, r)
		}
	}))
	// httptest sets its own certificate, so the current one is served
	// through a per-connection configuration.
	s.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return &tls.Config{Certificates: []tls.Certificate{s.cert}}, nil
	}}
	t.Cleanup(s.Close)
	return s
}

// podFiles points Fulcio at a pod's service account files in a temporary
// directory and at srv as the cluster's API server.
func podFiles(t *testing.T, srv *fakeAPIServer) (writeToken func(string), rotateCA func()) {
	t.Helper()
	dir := t.TempDir()
	origToken, origCA := k8sTokenFile, k8sServiceCA
	k8sTokenFile, k8sServiceCA = filepath.Join(dir, "token"), filepath.Join(dir, "ca.crt")
	t.Cleanup(func() { k8sTokenFile, k8sServiceCA = origToken, origCA })

	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)

	writeToken = func(token string) {
		t.Helper()
		srv.mu.Lock()
		srv.token = token
		srv.mu.Unlock()
		if err := os.WriteFile(k8sTokenFile, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rotateCA = func() {
		t.Helper()
		caPEM, cert, err := createServerTLS()
		if err != nil {
			t.Fatal(err)
		}
		srv.mu.Lock()
		srv.cert = cert
		srv.mu.Unlock()
		// The next request has to trust the new certificate.
		if srv.Listener != nil {
			srv.CloseClientConnections()
		}
		if err := os.WriteFile(k8sServiceCA, caPEM.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return writeToken, rotateCA
}

// signer adds a new signing key to srv and returns a function signing a
// token from issuer with it.
func (s *fakeAPIServer) signer(t *testing.T, kid string) func(issuer, audience string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.keys = append(s.keys, jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"})
	s.mu.Unlock()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	return func(issuer, audience string) string {
		raw, err := jwt.Signed(sig).Claims(jwt.Claims{
			Issuer:   issuer,
			Subject:  "system:serviceaccount:default:default",
			Audience: jwt.Audience{audience},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt: jwt.NewNumericDate(time.Now()),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
}

func inClusterConfig(issuers ...OIDCIssuer) *FulcioConfig {
	fc := &FulcioConfig{OIDCIssuers: map[string]OIDCIssuer{}}
	for _, iss := range issuers {
		fc.OIDCIssuers[iss.IssuerURL] = iss
	}
	return fc
}

// An in-cluster issuer's keys come from the API server, and the token and cluster CA
// are re-read as the kubelet rotates them.
func TestInClusterIssuer(t *testing.T) {
	srv := newFakeAPIServer(t, clusterIssuer)
	writeToken, rotateCA := podFiles(t, srv)
	rotateCA()
	srv.StartTLS()
	writeToken("token-1")
	sign1 := srv.signer(t, "key-1")

	fc := inClusterConfig(OIDCIssuer{IssuerURL: clusterIssuer, ClientID: "sigstore", Type: IssuerTypeKubernetes, InCluster: true})
	if err := fc.prepare(); err != nil {
		t.Fatal(err)
	}
	verifier, ok := fc.GetVerifier(clusterIssuer)
	if !ok {
		t.Fatal("no verifier for the in-cluster issuer")
	}
	ctx := context.Background()
	if _, err := verifier.Verify(ctx, sign1(clusterIssuer, "sigstore")); err != nil {
		t.Fatalf("token from the cluster: %v", err)
	}
	if _, err := verifier.Verify(ctx, sign1(clusterIssuer, "another")); err == nil {
		t.Error("token for another audience verified")
	}
	if _, err := verifier.Verify(ctx, sign1("https://kubernetes.default.svc", "sigstore")); err == nil {
		t.Error("token from another issuer verified")
	}

	// A key the verifier has not seen makes it fetch the keys again, now
	// with the new token and through the new CA.
	writeToken("token-2")
	rotateCA()
	sign2 := srv.signer(t, "key-2")
	if _, err := verifier.Verify(ctx, sign2(clusterIssuer, "sigstore")); err != nil {
		t.Fatalf("token signed with a new key after the token and CA rotated: %v", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.denied != 0 {
		t.Errorf("%d requests without the current token", srv.denied)
	}
}

// Verifying a token, as issuing every certificate does, uses the keys
// already fetched. It neither contacts the API server nor reads the token or
// CA files. Only a key the verifier has not seen fetches them again.
func TestInClusterIssuerVerifiesFromCache(t *testing.T) {
	srv := newFakeAPIServer(t, clusterIssuer)
	writeToken, rotateCA := podFiles(t, srv)
	rotateCA()
	srv.StartTLS()
	writeToken("token")
	sign := srv.signer(t, "key-1")

	fc := inClusterConfig(OIDCIssuer{IssuerURL: clusterIssuer, ClientID: "sigstore", Type: IssuerTypeKubernetes, InCluster: true})
	if err := fc.prepare(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	verify := func() error {
		verifier, ok := fc.GetVerifier(clusterIssuer)
		if !ok {
			t.Fatal("no verifier for the in-cluster issuer")
		}
		_, err := verifier.Verify(ctx, sign(clusterIssuer, "sigstore"))
		return err
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	requests := func() int {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.requests
	}
	fetched := requests()

	// Reading either file now would fail.
	for _, f := range []string{k8sTokenFile, k8sServiceCA} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 200 {
		if err := verify(); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
	}
	if n := requests() - fetched; n != 0 {
		t.Errorf("200 verifications made %d requests to the API server", n)
	}

	// A new key is fetched, which needs the files again.
	sign = srv.signer(t, "key-2")
	if err := verify(); err == nil || !strings.Contains(err.Error(), "service account token") {
		t.Errorf("new key without the token file: %v", err)
	}
	writeToken("token")
	rotateCA()
	if err := verify(); err != nil {
		t.Errorf("new key with the files back: %v", err)
	}
}

func TestInClusterIssuerMismatch(t *testing.T) {
	srv := newFakeAPIServer(t, "https://kubernetes.default.svc")
	writeToken, rotateCA := podFiles(t, srv)
	rotateCA()
	srv.StartTLS()
	writeToken("token")

	fc := inClusterConfig(OIDCIssuer{IssuerURL: clusterIssuer, ClientID: "sigstore", Type: IssuerTypeKubernetes, InCluster: true})
	if err := fc.prepare(); err != nil {
		t.Fatal(err)
	}
	if _, ok := fc.GetVerifier(clusterIssuer); ok {
		t.Error("verifier for an issuer the cluster does not serve")
	}
	provider, _, err := fc.inClusterProvider(context.Background(), fc.OIDCIssuers[clusterIssuer])
	if err == nil || !strings.Contains(err.Error(), `the cluster's issuer is "https://kubernetes.default.svc"`) {
		t.Errorf("provider %v, error %v", provider, err)
	}
}

// An in-cluster issuer without a URL takes the one the cluster reports, and
// Fulcio does not start without it.
func TestInClusterIssuerFromCluster(t *testing.T) {
	srv := newFakeAPIServer(t, clusterIssuer)
	writeToken, rotateCA := podFiles(t, srv)
	rotateCA()
	srv.StartTLS()
	writeToken("token")
	sign := srv.signer(t, "key")

	const unnamed = "oidc-issuers:\n  in-cluster:\n    client-id: sigstore\n    type: kubernetes\n    in-cluster: true\n"
	fc, err := Read([]byte(unnamed))
	if err != nil {
		t.Fatal(err)
	}
	iss, ok := fc.GetIssuer(clusterIssuer)
	if !ok || iss.IssuerURL != clusterIssuer || !iss.InCluster {
		t.Fatalf("cluster issuer %+v, %v", iss, ok)
	}
	if _, ok := fc.OIDCIssuers["in-cluster"]; ok {
		t.Error("the issuer is still filed under its configuration key")
	}
	verifier, ok := fc.GetVerifier(clusterIssuer)
	if !ok {
		t.Fatal("no verifier for the cluster's issuer")
	}
	if _, err := verifier.Verify(context.Background(), sign(clusterIssuer, "sigstore")); err != nil {
		t.Errorf("token from the cluster: %v", err)
	}
	published := false
	for _, i := range fc.ToIssuers() {
		published = published || i.GetIssuerUrl() == clusterIssuer
	}
	if !published {
		t.Error("the cluster's issuer is not in the published issuers")
	}

	again := unnamed + "  " + clusterIssuer + ":\n    issuer-url: " + clusterIssuer + "\n    client-id: other\n    type: email\n"
	if _, err := Read([]byte(again)); err == nil || !strings.Contains(err.Error(), "configured separately") {
		t.Errorf("cluster's issuer also listed: %v", err)
	}

	writeToken("token-2")
	if err := os.WriteFile(k8sTokenFile, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read([]byte(unnamed)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("API server refusing discovery: %v", err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := Read([]byte(unnamed)); err == nil || !strings.Contains(err.Error(), "KUBERNETES_SERVICE_HOST") {
		t.Errorf("outside a pod: %v", err)
	}
}

func TestInClusterIssuerNotInPod(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	fc := inClusterConfig(OIDCIssuer{IssuerURL: clusterIssuer, ClientID: "sigstore", Type: IssuerTypeKubernetes, InCluster: true})
	if _, _, err := fc.inClusterProvider(context.Background(), fc.OIDCIssuers[clusterIssuer]); err == nil || !strings.Contains(err.Error(), "KUBERNETES_SERVICE_HOST") {
		t.Errorf("outside a pod: %v", err)
	}
}

// With an in-cluster issuer, no other issuer gets the token or the cluster
// CA, even with the default Kubernetes issuer URL listed.
func TestInClusterIssuerTokenNotSentElsewhere(t *testing.T) {
	srv := newFakeAPIServer(t, clusterIssuer)
	writeToken, rotateCA := podFiles(t, srv)
	rotateCA()
	srv.StartTLS()
	writeToken("cluster-token")

	origCA := k8sCA
	k8sCA = k8sServiceCA
	t.Cleanup(func() { k8sCA = origCA })

	// The other issuer shares the cluster's CA, so trusting it with the
	// cluster CA alone would reach it and show the token.
	caPEM, err := os.ReadFile(k8sServiceCA)
	if err != nil {
		t.Fatal(err)
	}
	var leaked atomic.Bool
	var other *httptest.Server
	other = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": other.URL, "jwks_uri": other.URL + "/keys"})
		case "/keys":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{})
		}
	}))
	srv.mu.Lock()
	other.TLS = &tls.Config{Certificates: []tls.Certificate{srv.cert}}
	srv.mu.Unlock()
	other.StartTLS()
	t.Cleanup(other.Close)

	fc := inClusterConfig(
		OIDCIssuer{IssuerURL: clusterIssuer, ClientID: "sigstore", Type: IssuerTypeKubernetes, InCluster: true},
		OIDCIssuer{IssuerURL: k8sIssuerURL, ClientID: "sigstore", Type: IssuerTypeKubernetes},
		OIDCIssuer{IssuerURL: other.URL, ClientID: "sigstore", Type: IssuerTypeKubernetes, CACert: string(caPEM)},
	)
	if err := fc.prepare(); err != nil {
		t.Fatal(err)
	}
	_, ok := fc.GetVerifier(other.URL)
	if leaked.Load() {
		t.Error("the service account token was sent to another kubernetes issuer")
	}
	if !ok {
		t.Error("the other issuer, trusted through its own CACert, has no verifier")
	}
	if _, ok := fc.GetVerifier(clusterIssuer); !ok {
		t.Error("no verifier for the in-cluster issuer")
	}
}

func TestValidateInClusterIssuer(t *testing.T) {
	cluster := OIDCIssuer{IssuerURL: clusterIssuer, ClientID: "sigstore", Type: IssuerTypeKubernetes, InCluster: true}
	caPEM, _, err := createServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	withCA := cluster
	withCA.CACert = caPEM.String()
	email := cluster
	email.Type = IssuerTypeEmail
	second := cluster
	second.IssuerURL = "https://kubernetes.default.svc"

	for _, c := range []struct {
		name string
		conf *FulcioConfig
		err  string
	}{
		{"one in-cluster issuer", inClusterConfig(cluster), ""},
		{"not kubernetes", inClusterConfig(email), "must have type kubernetes"},
		{"with a CACert", inClusterConfig(withCA), "cannot set CACert"},
		{"two", inClusterConfig(cluster, second), "only one issuer can be in-cluster"},
		{"meta issuer", &FulcioConfig{MetaIssuers: map[string]OIDCIssuer{"https://*.example.com": cluster}}, "cannot be in-cluster"},
	} {
		err := validateConfig(c.conf)
		if c.err == "" && err != nil || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.err)
		}
	}

	parsed, err := parseConfig([]byte("oidc-issuers:\n  " + clusterIssuer + ":\n    issuer-url: " + clusterIssuer +
		"\n    client-id: sigstore\n    type: kubernetes\n    in-cluster: true\n"))
	if err != nil || !parsed.OIDCIssuers[clusterIssuer].InCluster {
		t.Errorf("in-cluster from YAML: %+v, %v", parsed, err)
	}
}
