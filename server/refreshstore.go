// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/util/mak"
)

const refreshTokensFile = "oidc-refresh-tokens.json"

// hashRefreshToken returns the key under which refresh token rt is stored in
// s.refreshToken and in the refresh tokens file. Only the SHA-256 of a token is
// kept, so that neither the file nor the map yields a token that works. The
// token is 32 random bytes, so a plain hash is enough.
func hashRefreshToken(rt string) string {
	sum := sha256.Sum256([]byte(rt))
	return hex.EncodeToString(sum[:])
}

// refreshTokensPath returns the path to the refresh tokens file.
func (s *IDPServer) refreshTokensPath() string {
	if s.stateDir != "" {
		return filepath.Join(s.stateDir, refreshTokensFile)
	}
	return refreshTokensFile
}

// LoadRefreshTokens loads the refresh tokens saved by an earlier run and turns
// on saving them from now on, so that relying parties do not have to send
// their users through /authorize again after tsidp restarts.
//
// It must be called after LoadFunnelClients: a token is only kept if the
// client it was issued to still exists. Expired tokens are dropped.
//
// Access tokens and authorization codes are not saved. Both live for five
// minutes, and a client that loses its access token uses its refresh token.
func (s *IDPServer) LoadRefreshTokens() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.persistRefreshTokens = true

	b, err := os.ReadFile(s.refreshTokensPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	var stored map[string]*AuthRequest
	if err := json.Unmarshal(b, &stored); err != nil {
		return fmt.Errorf("reading %s: %w", refreshTokensFile, err)
	}

	now := time.Now()
	for key, ar := range stored {
		if key == "" || ar == nil {
			continue
		}
		if !ar.ValidTill.IsZero() && now.After(ar.ValidTill) {
			continue
		}
		// The file holds only the client's ID. Point the token at the
		// client as it is now, so that it is checked against the current
		// secret, and drop it if the client has been deleted.
		if ar.FunnelRP != nil {
			client, ok := s.funnelClients[ar.FunnelRP.ID]
			if !ok {
				continue
			}
			ar.FunnelRP = client
		}
		mak.Set(&s.refreshToken, key, ar)
	}
	return nil
}

// saveRefreshTokensLocked writes the refresh tokens to disk if saving is on.
// A failure is logged and not returned: the tokens still work until tsidp
// restarts, which is no worse than not saving them at all.
// Caller must hold s.mu lock
func (s *IDPServer) saveRefreshTokensLocked() {
	if !s.persistRefreshTokens {
		return
	}
	if err := s.storeRefreshTokensLocked(); err != nil {
		slog.Error("could not save refresh tokens", slog.Any("error", err))
	}
}

// storeRefreshTokensLocked persists the refresh tokens to disk.
// Caller must hold s.mu lock
func (s *IDPServer) storeRefreshTokensLocked() error {
	stored := make(map[string]*AuthRequest, len(s.refreshToken))
	for key, ar := range s.refreshToken {
		c := *ar
		if ar.FunnelRP != nil {
			// The client, with its secret, is already in the clients
			// file. Keep only what is needed to find it again.
			c.FunnelRP = &FunnelClient{ID: ar.FunnelRP.ID}
		}
		c.RemoteUser = storedRemoteUser(ar.RemoteUser)
		stored[key] = &c
	}

	b, err := json.Marshal(stored)
	if err != nil {
		return err
	}

	// Write to a temporary file and rename it, so that a crash part way
	// through cannot leave a truncated file that loses every token.
	path := s.refreshTokensPath()
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+refreshTokensFile+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed

	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// storedRemoteUser returns the part of who that is saved with a refresh token.
//
// A refresh does not use the saved WhoIs result to build tokens: it asks
// tailscaled again (see recheckRefreshUser), which needs only the node's ID,
// owner and address. The rest of the WhoIs result (node keys, endpoints,
// Hostinfo, the grants in CapMap) is not written to disk.
func storedRemoteUser(who *apitype.WhoIsResponse) *apitype.WhoIsResponse {
	if who == nil {
		return nil
	}
	out := &apitype.WhoIsResponse{}
	if n := who.Node; n != nil {
		out.Node = &tailcfg.Node{
			ID:        n.ID,
			StableID:  n.StableID,
			Name:      n.Name,
			User:      n.User,
			Addresses: n.Addresses,
		}
	}
	if up := who.UserProfile; up != nil {
		out.UserProfile = &tailcfg.UserProfile{
			ID:        up.ID,
			LoginName: up.LoginName,
		}
	}
	return out
}
