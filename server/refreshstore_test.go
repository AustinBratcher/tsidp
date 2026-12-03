// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func refreshStoreTestUser() *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:        7,
			Name:      "laptop.example.ts.net",
			User:      tailcfg.UserID(42),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.7/32")},
		},
		UserProfile: &tailcfg.UserProfile{
			LoginName:   "user@example.com",
			DisplayName: "Test User",
		},
	}
}

// newRefreshStoreServer returns a server that saves refresh tokens to dir and
// knows one client, as a server would after LoadFunnelClients.
func newRefreshStoreServer(t *testing.T, dir string) *IDPServer {
	t.Helper()
	s := New(nil, dir, false, false, false)
	s.serverURL = "https://idp.test.ts.net"
	s.funnelClients["test-client"] = &FunnelClient{ID: "test-client", Secret: "test-secret"}
	if err := s.LoadRefreshTokens(); err != nil {
		t.Fatalf("LoadRefreshTokens: %v", err)
	}
	return s
}

func TestRefreshTokensSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s1 := newRefreshStoreServer(t, dir)

	s1.mu.Lock()
	s1.refreshToken["live"] = &AuthRequest{
		FunnelRP:   s1.funnelClients["test-client"],
		ClientID:   "test-client",
		Scopes:     []string{"openid", "email"},
		Resources:  []string{"https://mcp.example.com/mcp"},
		RemoteUser: refreshStoreTestUser(),
		ValidTill:  time.Now().Add(time.Hour),
	}
	s1.refreshToken["expired"] = &AuthRequest{
		FunnelRP:  s1.funnelClients["test-client"],
		ClientID:  "test-client",
		ValidTill: time.Now().Add(-time.Hour),
	}
	s1.refreshToken["client-gone"] = &AuthRequest{
		FunnelRP:  &FunnelClient{ID: "deleted-client", Secret: "x"},
		ClientID:  "deleted-client",
		ValidTill: time.Now().Add(time.Hour),
	}
	s1.saveRefreshTokensLocked()
	s1.mu.Unlock()

	path := filepath.Join(dir, refreshTokensFile)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("refresh tokens file not written: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0600 {
		t.Errorf("file mode = %o, want 600", got)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "test-secret") {
		t.Error("the client secret was written to the refresh tokens file")
	}

	s2 := newRefreshStoreServer(t, dir)

	if _, ok := s2.refreshToken["expired"]; ok {
		t.Error("an expired token was loaded")
	}
	if _, ok := s2.refreshToken["client-gone"]; ok {
		t.Error("a token for a deleted client was loaded")
	}
	ar, ok := s2.refreshToken["live"]
	if !ok {
		t.Fatal("the live token was not loaded")
	}
	if ar.FunnelRP != s2.funnelClients["test-client"] {
		t.Error("the loaded token does not point at the server's current client")
	}
	if got := strings.Join(ar.Scopes, " "); got != "openid email" {
		t.Errorf("scopes = %q", got)
	}
	if len(ar.Resources) != 1 || ar.Resources[0] != "https://mcp.example.com/mcp" {
		t.Errorf("resources = %v", ar.Resources)
	}
	// recheckRefreshUser needs these to survive the round trip.
	n := ar.RemoteUser.Node
	if n.ID != 7 || n.User != 42 || len(n.Addresses) != 1 || n.Addresses[0].Addr().String() != "100.64.0.7" {
		t.Errorf("node not restored: id=%v user=%v addrs=%v", n.ID, n.User, n.Addresses)
	}
	if ar.RemoteUser.UserProfile.LoginName != "user@example.com" {
		t.Errorf("user profile not restored: %+v", ar.RemoteUser.UserProfile)
	}
}

// A refresh token works once. That has to hold across a restart too: the used
// token must not come back, and its replacement must be there.
func TestRefreshGrantAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	user := refreshStoreTestUser()

	s1 := newRefreshStoreServer(t, dir)
	s1.lc = newTestWhoIsClient(t, user, false)
	s1.mu.Lock()
	s1.refreshToken["first"] = &AuthRequest{
		FunnelRP:   s1.funnelClients["test-client"],
		ClientID:   "test-client",
		Scopes:     []string{"openid"},
		RemoteUser: user,
		ValidTill:  time.Now().Add(time.Hour),
	}
	s1.saveRefreshTokensLocked()
	s1.mu.Unlock()

	refresh := func(s *IDPServer, rt string) (int, string) {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"client_id":     {"test-client"},
			"client_secret": {"test-secret"},
		}
		req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		s.serveToken(rr, req)
		var resp struct {
			RefreshToken string `json:"refresh_token"`
		}
		json.Unmarshal(rr.Body.Bytes(), &resp)
		return rr.Code, resp.RefreshToken
	}

	// Restart, then use the token saved before the restart.
	s2 := newRefreshStoreServer(t, dir)
	s2.lc = newTestWhoIsClient(t, user, false)
	code, second := refresh(s2, "first")
	if code != http.StatusOK || second == "" {
		t.Fatalf("refresh after restart: status %d, new token %q", code, second)
	}

	// Restart again: the used token is gone, the new one works.
	s3 := newRefreshStoreServer(t, dir)
	s3.lc = newTestWhoIsClient(t, user, false)
	if code, _ := refresh(s3, "first"); code != http.StatusBadRequest {
		t.Errorf("reusing a spent token after restart: status %d, want 400", code)
	}
	if code, _ := refresh(s3, second); code != http.StatusOK {
		t.Errorf("using the replacement token after restart: status %d, want 200", code)
	}
}

// A token that fails client authentication is spent all the same, and must
// stay spent after a restart.
func TestFailedRefreshStaysSpentAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	s1 := newRefreshStoreServer(t, dir)
	s1.mu.Lock()
	s1.refreshToken["first"] = &AuthRequest{
		FunnelRP:   s1.funnelClients["test-client"],
		ClientID:   "test-client",
		RemoteUser: refreshStoreTestUser(),
		ValidTill:  time.Now().Add(time.Hour),
	}
	s1.saveRefreshTokensLocked()
	s1.mu.Unlock()

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {"first"},
		"client_id":     {"test-client"},
		"client_secret": {"wrong"},
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s1.serveToken(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", rr.Code)
	}

	s2 := newRefreshStoreServer(t, dir)
	if _, ok := s2.refreshToken["first"]; ok {
		t.Error("a spent token came back after restart")
	}
}

func TestDeletingClientRemovesSavedTokens(t *testing.T) {
	dir := t.TempDir()
	s1 := newRefreshStoreServer(t, dir)
	s1.mu.Lock()
	s1.refreshToken["first"] = &AuthRequest{
		FunnelRP:  s1.funnelClients["test-client"],
		ClientID:  "test-client",
		ValidTill: time.Now().Add(time.Hour),
	}
	s1.saveRefreshTokensLocked()
	s1.deleteClientTokensLocked("test-client")
	s1.mu.Unlock()

	// The client itself is still known to the next server, so only the
	// saved file decides whether the token comes back.
	s2 := newRefreshStoreServer(t, dir)
	if len(s2.refreshToken) != 0 {
		t.Errorf("tokens of a deleted client were loaded: %d", len(s2.refreshToken))
	}
}

func TestRefreshTokensNotSavedUnlessLoaded(t *testing.T) {
	dir := t.TempDir()
	s := New(nil, dir, false, false, false)
	s.mu.Lock()
	s.refreshToken["x"] = &AuthRequest{ValidTill: time.Now().Add(time.Hour)}
	s.saveRefreshTokensLocked()
	s.mu.Unlock()
	if _, err := os.Stat(filepath.Join(dir, refreshTokensFile)); !os.IsNotExist(err) {
		t.Errorf("file written without LoadRefreshTokens: %v", err)
	}
}

func TestLoadRefreshTokensCorruptFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, refreshTokensFile), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	s := New(nil, dir, false, false, false)
	if err := s.LoadRefreshTokens(); err == nil {
		t.Error("expected an error for a corrupt file")
	}
	if len(s.refreshToken) != 0 {
		t.Errorf("tokens loaded from a corrupt file: %d", len(s.refreshToken))
	}
}
