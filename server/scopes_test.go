// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

const testCustomScope = "coach.workouts.write"

func TestParseAdditionalScopes(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{name: "empty", in: "", want: nil},
		{name: "only whitespace", in: "  \t\n ", want: nil},
		{name: "one scope", in: testCustomScope, want: []string{testCustomScope}},
		{name: "several scopes", in: "a.read  a.write\tb:admin", want: []string{"a.read", "a.write", "b:admin"}},
		{name: "duplicates removed", in: "a.read a.read a.write a.read", want: []string{"a.read", "a.write"}},
		{name: "standard scope openid", in: "a.read openid", wantErr: true},
		{name: "standard scope email", in: "email", wantErr: true},
		{name: "standard scope offline_access", in: "offline_access", wantErr: true},
		{name: "double quote", in: `a"b`, wantErr: true},
		{name: "backslash", in: `a\b`, wantErr: true},
		{name: "non-ascii", in: "café", wantErr: true},
		{name: "control character", in: "a\x01b", wantErr: true},
		{name: "case differs from standard is a distinct scope", in: "OpenID", want: []string{"OpenID"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAdditionalScopes(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSetAdditionalScopes(t *testing.T) {
	srv := New(nil, "", false, false, false)
	if got := srv.supportedScopes().AsSlice(); !slices.Equal(got, openIDSupportedScopes.AsSlice()) {
		t.Fatalf("default supported scopes = %q, want %q", got, openIDSupportedScopes.AsSlice())
	}
	if err := srv.SetAdditionalScopes([]string{"profile"}); err == nil {
		t.Error("SetAdditionalScopes accepted a standard scope")
	}
	if err := srv.SetAdditionalScopes([]string{"a b", "a"}); err != nil {
		t.Fatalf("SetAdditionalScopes: %v", err)
	}
	want := append(openIDSupportedScopes.AsSlice(), "a", "b")
	if got := srv.supportedScopes().AsSlice(); !slices.Equal(got, want) {
		t.Errorf("supported scopes = %q, want %q", got, want)
	}
	// The package-level standard list must not be modified.
	if openIDSupportedScopes.Len() != 4 {
		t.Errorf("openIDSupportedScopes modified: %q", openIDSupportedScopes.AsSlice())
	}
}

func TestScopesGrantedByRules(t *testing.T) {
	tests := []struct {
		name  string
		rules []capRule
		want  []string
	}{
		{name: "no rules", want: nil},
		{name: "no scope claim", rules: []capRule{{ExtraClaims: map[string]any{"role": "admin"}}}, want: nil},
		{name: "space-delimited string", rules: []capRule{{ExtraClaims: map[string]any{"scope": "a.read  a.write"}}}, want: []string{"a.read", "a.write"}},
		{name: "list of strings", rules: []capRule{{ExtraClaims: map[string]any{"scope": []any{"a.read", "a.write"}}}}, want: []string{"a.read", "a.write"}},
		{name: "list entry with spaces", rules: []capRule{{ExtraClaims: map[string]any{"scope": []any{"a.read a.write"}}}}, want: []string{"a.read", "a.write"}},
		{name: "non-string list entries ignored", rules: []capRule{{ExtraClaims: map[string]any{"scope": []any{"a.read", 1.0, true, nil, map[string]any{"x": "a.write"}}}}}, want: []string{"a.read"}},
		{name: "number ignored", rules: []capRule{{ExtraClaims: map[string]any{"scope": 42.0}}}, want: nil},
		{name: "object ignored", rules: []capRule{{ExtraClaims: map[string]any{"scope": map[string]any{"a.read": true}}}}, want: nil},
		{name: "empty string", rules: []capRule{{ExtraClaims: map[string]any{"scope": ""}}}, want: nil},
		{name: "other key name is not a grant", rules: []capRule{{ExtraClaims: map[string]any{"scopes": "a.read"}}}, want: nil},
		{
			name: "union across rules",
			rules: []capRule{
				{ExtraClaims: map[string]any{"scope": "a.read"}},
				{ExtraClaims: map[string]any{"scope": []any{"a.write", "a.read"}}},
			},
			want: []string{"a.read", "a.write"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Round-trip through the capability JSON so values have the types
			// UnmarshalCapJSON produces.
			who := &apitype.WhoIsResponse{CapMap: tailcfg.PeerCapMap{
				tailcfg.PeerCapabilityTsIDP: marshalCapRules(tt.rules),
			}}
			rules, err := tailcfg.UnmarshalCapJSON[capRule](who.CapMap, tailcfg.PeerCapabilityTsIDP)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for scope := range scopesGrantedByRules(rules) {
				got = append(got, scope)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGrantScopes(t *testing.T) {
	grantedWho := refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"scope": testCustomScope})
	ungrantedWho := refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"role": "admin"})
	noCapsWho := refreshRecheckWhoIs(501, "alice@example.com", nil)

	tests := []struct {
		name       string
		additional []string
		requested  []string
		who        *apitype.WhoIsResponse
		want       []string
	}{
		{
			name:      "standard scopes need no grant",
			requested: []string{"openid", "email", "profile", "offline_access"},
			who:       noCapsWho,
			want:      []string{"openid", "email", "profile", "offline_access"},
		},
		{
			name:       "granted custom scope kept",
			additional: []string{testCustomScope},
			requested:  []string{"openid", testCustomScope},
			who:        grantedWho,
			want:       []string{"openid", testCustomScope},
		},
		{
			name:       "ungranted custom scope dropped",
			additional: []string{testCustomScope},
			requested:  []string{"openid", testCustomScope},
			who:        ungrantedWho,
			want:       []string{"openid"},
		},
		{
			name:       "no capability at all",
			additional: []string{testCustomScope},
			requested:  []string{"openid", testCustomScope},
			who:        noCapsWho,
			want:       []string{"openid"},
		},
		{
			name:      "granted but not configured is dropped",
			requested: []string{"openid", testCustomScope},
			who:       grantedWho,
			want:      []string{"openid"},
		},
		{
			name:       "configured and granted other scope only",
			additional: []string{testCustomScope, "coach.workouts.read"},
			requested:  []string{"openid", "coach.workouts.read"},
			who:        grantedWho,
			want:       []string{"openid"},
		},
		{
			name:       "grant naming a standard scope changes nothing",
			additional: []string{testCustomScope},
			requested:  []string{"openid", "email"},
			who:        refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"scope": "openid"}),
			want:       []string{"openid", "email"},
		},
		{
			name:       "only custom scope, not granted",
			additional: []string{testCustomScope},
			requested:  []string{testCustomScope},
			who:        ungrantedWho,
			want:       []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := New(nil, "", false, false, false)
			if err := srv.SetAdditionalScopes(tt.additional); err != nil {
				t.Fatal(err)
			}
			got, err := srv.grantScopes(tt.requested, tt.who)
			if err != nil {
				t.Fatalf("grantScopes: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCustomScopesMetadata(t *testing.T) {
	tests := []struct {
		name       string
		additional []string
		want       []string
	}{
		{name: "no additional scopes", want: openIDSupportedScopes.AsSlice()},
		{name: "additional scopes", additional: []string{testCustomScope, "coach.workouts.read"}, want: append(openIDSupportedScopes.AsSlice(), testCustomScope, "coach.workouts.read")},
	}
	for _, tt := range tests {
		for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
			t.Run(tt.name+path, func(t *testing.T) {
				srv := New(nil, "", false, false, false)
				srv.serverURL = "https://idp.test.ts.net"
				if err := srv.SetAdditionalScopes(tt.additional); err != nil {
					t.Fatal(err)
				}
				rr := httptest.NewRecorder()
				req := httptest.NewRequest("GET", path, nil)
				if strings.Contains(path, "openid") {
					srv.serveOpenIDConfig(rr, req)
				} else {
					srv.serveOAuthMetadata(rr, req)
				}
				var md struct {
					ScopesSupported []string `json:"scopes_supported"`
				}
				if err := json.Unmarshal(rr.Body.Bytes(), &md); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(md.ScopesSupported, tt.want) {
					t.Errorf("scopes_supported = %q, want %q", md.ScopesSupported, tt.want)
				}
			})
		}
	}
}

// scopeFlow drives /authorize, /token and /introspect against a server whose
// WhoIs results can be changed between steps.
type scopeFlow struct {
	t     *testing.T
	srv   *IDPServer
	whois *whoisRoundTripper
}

const (
	scopeFlowClientID     = "test-client"
	scopeFlowClientSecret = "test-secret"
	scopeFlowRedirectURI  = "https://rp.example.com/callback"
)

func newScopeFlow(t *testing.T, additional []string, who *apitype.WhoIsResponse) *scopeFlow {
	t.Helper()
	whois := &whoisRoundTripper{response: who}
	srv := setupTestServer(t, &local.Client{Transport: whois})
	srv.refreshToken = make(map[string]*AuthRequest)
	srv.funnelClients[scopeFlowClientID].RedirectURIs = []string{scopeFlowRedirectURI}
	if err := srv.SetAdditionalScopes(additional); err != nil {
		t.Fatal(err)
	}
	return &scopeFlow{t: t, srv: srv, whois: whois}
}

// authorize visits /authorize from remoteAddr and returns the redirect's
// query parameters.
func (f *scopeFlow) authorize(scope, remoteAddr string) url.Values {
	f.t.Helper()
	q := url.Values{
		"client_id":    {scopeFlowClientID},
		"redirect_uri": {scopeFlowRedirectURI},
		"scope":        {scope},
	}
	req := httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil)
	req.RemoteAddr = remoteAddr
	rr := httptest.NewRecorder()
	f.srv.serveAuthorize(rr, req)
	if rr.Code != http.StatusFound {
		f.t.Fatalf("authorize: got %d: %s", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		f.t.Fatalf("parse redirect: %v", err)
	}
	return loc.Query()
}

func (f *scopeFlow) postToken(form url.Values) *httptest.ResponseRecorder {
	f.t.Helper()
	form.Set("client_id", scopeFlowClientID)
	form.Set("client_secret", scopeFlowClientSecret)
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	f.srv.serveToken(rr, req)
	return rr
}

// tokenResponse decodes a token response into the struct and also the raw
// map, so the presence of "scope" can be checked.
func (f *scopeFlow) tokenResponse(rr *httptest.ResponseRecorder) (oidcTokenResponse, map[string]any) {
	f.t.Helper()
	if rr.Code != http.StatusOK {
		f.t.Fatalf("token: got %d: %s", rr.Code, rr.Body.String())
	}
	var tok oidcTokenResponse
	var raw map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &tok); err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
		f.t.Fatal(err)
	}
	return tok, raw
}

func (f *scopeFlow) login(scope string) (oidcTokenResponse, map[string]any) {
	f.t.Helper()
	q := f.authorize(scope, "100.64.0.10:12345")
	if e := q.Get("error"); e != "" {
		f.t.Fatalf("authorize error %q: %s", e, q.Get("error_description"))
	}
	return f.tokenResponse(f.postToken(url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {q.Get("code")},
		"redirect_uri": {scopeFlowRedirectURI},
	}))
}

func (f *scopeFlow) refresh(rt string) (oidcTokenResponse, map[string]any) {
	f.t.Helper()
	return f.tokenResponse(f.postToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt},
	}))
}

// introspectScope returns the "scope" reported by /introspect for at.
func (f *scopeFlow) introspectScope(at string) string {
	f.t.Helper()
	form := url.Values{"token": {at}, "client_id": {scopeFlowClientID}, "client_secret": {scopeFlowClientSecret}}
	req := httptest.NewRequest("POST", "/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	f.srv.serveIntrospect(rr, req)
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		f.t.Fatal(err)
	}
	if resp["active"] != true {
		f.t.Fatalf("introspect: token not active: %v", resp)
	}
	s, _ := resp["scope"].(string)
	return s
}

func idTokenClaims(t *testing.T, idToken string) map[string]any {
	t.Helper()
	tok, err := jwt.ParseSigned(idToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("parse id_token: %v", err)
	}
	var claims map[string]any
	if err := tok.Claims(oidcTestingPublicKey(t), &claims); err != nil {
		t.Fatalf("verify id_token: %v", err)
	}
	return claims
}

// TestCustomScopesFlow checks custom scopes through sign-in, introspection
// and refresh, with the user's grant changing between steps.
func TestCustomScopesFlow(t *testing.T) {
	granted := func() *apitype.WhoIsResponse {
		return refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"scope": testCustomScope, "role": "admin"})
	}
	ungranted := func() *apitype.WhoIsResponse {
		return refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"role": "admin"})
	}
	const requested = "openid email " + testCustomScope

	type step struct {
		who       func() *apitype.WhoIsResponse // WhoIs result before the refresh
		wantScope string                        // granted scope after the refresh
		wantResp  bool                          // token response carries "scope"
	}
	tests := []struct {
		name          string
		loginWho      func() *apitype.WhoIsResponse
		wantLogin     string
		wantLoginResp bool
		refreshes     []step
	}{
		{
			name:      "granted scope is kept across refreshes",
			loginWho:  granted,
			wantLogin: requested,
			refreshes: []step{
				{who: granted, wantScope: requested},
				{who: granted, wantScope: requested},
			},
		},
		{
			name:          "ungranted scope is dropped at sign-in",
			loginWho:      ungranted,
			wantLogin:     "openid email",
			wantLoginResp: true,
			refreshes: []step{
				{who: ungranted, wantScope: "openid email"},
			},
		},
		{
			name:      "revoked grant drops the scope at refresh and it stays dropped",
			loginWho:  granted,
			wantLogin: requested,
			refreshes: []step{
				{who: ungranted, wantScope: "openid email", wantResp: true},
				{who: granted, wantScope: "openid email"},
			},
		},
		{
			name:          "grant added after sign-in does not add the scope on refresh",
			loginWho:      ungranted,
			wantLogin:     "openid email",
			wantLoginResp: true,
			refreshes: []step{
				{who: granted, wantScope: "openid email"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newScopeFlow(t, []string{testCustomScope}, tt.loginWho())
			tok, raw := f.login(requested)

			if got := f.introspectScope(tok.AccessToken); got != tt.wantLogin {
				t.Errorf("login: introspect scope = %q, want %q", got, tt.wantLogin)
			}
			if _, ok := raw["scope"]; ok != tt.wantLoginResp {
				t.Errorf("login: token response has scope = %v, want %v (%v)", ok, tt.wantLoginResp, raw["scope"])
			}
			if tt.wantLoginResp && tok.Scope != tt.wantLogin {
				t.Errorf("login: token response scope = %q, want %q", tok.Scope, tt.wantLogin)
			}
			claims := idTokenClaims(t, tok.IDToken)
			if _, ok := claims["scope"]; ok {
				t.Errorf("login: id_token carries the scope grant: %v", claims["scope"])
			}
			if claims["role"] != "admin" {
				t.Errorf("login: id_token role = %v, want other extraClaims kept", claims["role"])
			}

			rt := tok.RefreshToken
			for i, st := range tt.refreshes {
				f.whois.response = st.who()
				tok, raw := f.refresh(rt)
				if got := f.introspectScope(tok.AccessToken); got != st.wantScope {
					t.Errorf("refresh %d: introspect scope = %q, want %q", i, got, st.wantScope)
				}
				if got := strings.Join(f.srv.refreshToken[hashRefreshToken(tok.RefreshToken)].Scopes, " "); got != st.wantScope {
					t.Errorf("refresh %d: stored refresh grant scope = %q, want %q", i, got, st.wantScope)
				}
				if _, ok := raw["scope"]; ok != st.wantResp {
					t.Errorf("refresh %d: token response has scope = %v, want %v", i, ok, st.wantResp)
				}
				if st.wantResp && tok.Scope != st.wantScope {
					t.Errorf("refresh %d: token response scope = %q, want %q", i, tok.Scope, st.wantScope)
				}
				rt = tok.RefreshToken
			}
		})
	}
}

// TestCustomScopesAuthorizeErrors checks the cases /authorize refuses.
func TestCustomScopesAuthorizeErrors(t *testing.T) {
	granted := refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"scope": testCustomScope})
	ungranted := refreshRecheckWhoIs(501, "alice@example.com", nil)
	tests := []struct {
		name       string
		additional []string
		who        *apitype.WhoIsResponse
		scope      string
		wantError  string
	}{
		{
			name:      "no flag: custom scope is refused as today",
			who:       granted,
			scope:     "openid " + testCustomScope,
			wantError: ecInvalidScope,
		},
		{
			name:       "unconfigured scope is refused",
			additional: []string{testCustomScope},
			who:        granted,
			scope:      "openid other.scope",
			wantError:  ecInvalidScope,
		},
		{
			name:       "only an ungranted custom scope requested",
			additional: []string{testCustomScope},
			who:        ungranted,
			scope:      testCustomScope,
			wantError:  ecInvalidScope,
		},
		{
			name:       "only a granted custom scope requested",
			additional: []string{testCustomScope},
			who:        granted,
			scope:      testCustomScope,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newScopeFlow(t, tt.additional, tt.who)
			q := f.authorize(tt.scope, "100.64.0.10:12345")
			if got := q.Get("error"); got != tt.wantError {
				t.Errorf("error = %q (%s), want %q", got, q.Get("error_description"), tt.wantError)
			}
		})
	}
}

// TestCustomScopesLoopback checks that a sign-in from loopback is checked
// against the WhoIs result like any other, and is not given the allow-all
// access addGrantAccessContext gives loopback for the admin UI.
func TestCustomScopesLoopback(t *testing.T) {
	f := newScopeFlow(t, []string{testCustomScope}, refreshRecheckWhoIs(501, "alice@example.com", nil))
	q := f.authorize("openid "+testCustomScope, "127.0.0.1:12345")
	tok, _ := f.tokenResponse(f.postToken(url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {q.Get("code")},
		"redirect_uri": {scopeFlowRedirectURI},
	}))
	if got := f.introspectScope(tok.AccessToken); got != "openid" {
		t.Errorf("introspect scope = %q, want %q", got, "openid")
	}
	if tok.Scope != "openid" {
		t.Errorf("token response scope = %q, want %q", tok.Scope, "openid")
	}
}

// TestCustomScopesNoFlagUnchanged checks that without -additional-scopes a
// "scope" extraClaim is still passed through as a claim and the token
// response carries no scope, as before.
func TestCustomScopesNoFlagUnchanged(t *testing.T) {
	f := newScopeFlow(t, nil, refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"scope": testCustomScope}))
	tok, raw := f.login("openid email")
	if _, ok := raw["scope"]; ok {
		t.Errorf("token response has scope %v, want none", raw["scope"])
	}
	if got := f.introspectScope(tok.AccessToken); got != "openid email" {
		t.Errorf("introspect scope = %q, want %q", got, "openid email")
	}
	if got := idTokenClaims(t, tok.IDToken)["scope"]; got != testCustomScope {
		t.Errorf("id_token scope claim = %v, want %q passed through", got, testCustomScope)
	}
}

// TestCustomScopesConfigRemoved checks that a refresh grant holding a custom
// scope loses it once the scope is no longer configured (for example after a
// restart with persisted refresh tokens).
func TestCustomScopesConfigRemoved(t *testing.T) {
	f := newScopeFlow(t, []string{testCustomScope}, refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"scope": testCustomScope}))
	tok, _ := f.login("openid " + testCustomScope)
	f.srv.additionalScopes = nil
	tok, _ = f.refresh(tok.RefreshToken)
	if got := f.introspectScope(tok.AccessToken); got != "openid" {
		t.Errorf("introspect scope = %q, want %q", got, "openid")
	}
}

// TestCustomScopesUserInfo checks that the scope grant is not reported as a
// claim by /userinfo when additional scopes are configured.
func TestCustomScopesUserInfo(t *testing.T) {
	for _, additional := range [][]string{nil, {testCustomScope}} {
		who := refreshRecheckWhoIs(501, "alice@example.com", nil)
		who.CapMap = tailcfg.PeerCapMap{
			tailcfg.PeerCapabilityTsIDP: marshalCapRules([]capRule{{
				IncludeInUserInfo: true,
				ExtraClaims:       map[string]any{"scope": testCustomScope, "role": "admin"},
			}}),
		}
		f := newScopeFlow(t, additional, who)
		tok, _ := f.login("openid")

		req := httptest.NewRequest("GET", "/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		rr := httptest.NewRecorder()
		f.srv.serveUserInfo(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("userinfo: got %d: %s", rr.Code, rr.Body.String())
		}
		var ui map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &ui); err != nil {
			t.Fatal(err)
		}
		_, hasScope := ui["scope"]
		if wantScope := additional == nil; hasScope != wantScope {
			t.Errorf("additional=%q: userinfo has scope = %v, want %v", additional, hasScope, wantScope)
		}
		if ui["role"] != "admin" {
			t.Errorf("additional=%q: userinfo role = %v, want admin", additional, ui["role"])
		}
	}
}

// TestCustomScopesTokenExchange checks that an exchanged token carries no
// custom scope the subject token did not have, whatever the exchange asks for.
func TestCustomScopesTokenExchange(t *testing.T) {
	stsRule := capRule{Users: []string{"*"}, Resources: []string{"https://api.example.com"}}
	tests := []struct {
		name      string
		grant     map[string]any
		login     string
		wantScope string
	}{
		{
			name:      "subject token has the custom scope",
			grant:     map[string]any{"scope": testCustomScope},
			login:     "openid " + testCustomScope,
			wantScope: "openid " + testCustomScope,
		},
		{
			name:      "subject token lacks the custom scope (not granted)",
			grant:     map[string]any{"role": "admin"},
			login:     "openid " + testCustomScope,
			wantScope: "openid",
		},
		{
			name:      "subject token lacks the custom scope (not requested)",
			grant:     map[string]any{"scope": testCustomScope},
			login:     "openid",
			wantScope: "openid",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			who := refreshRecheckWhoIs(501, "alice@example.com", nil)
			rule := stsRule
			rule.ExtraClaims = tt.grant
			who.CapMap = tailcfg.PeerCapMap{tailcfg.PeerCapabilityTsIDP: marshalCapRules([]capRule{rule})}
			f := newScopeFlow(t, []string{testCustomScope}, who)
			f.srv.enableSTS = true
			tok, _ := f.login(tt.login)

			rr := f.postToken(url.Values{
				"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
				"subject_token":      {tok.AccessToken},
				"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
				"audience":           {"https://api.example.com"},
				"scope":              {"openid " + testCustomScope},
			})
			if rr.Code != http.StatusOK {
				t.Fatalf("token exchange: got %d: %s", rr.Code, rr.Body.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			at, _ := resp["access_token"].(string)
			if got := f.introspectScope(at); got != tt.wantScope {
				t.Errorf("exchanged token scope = %q, want %q", got, tt.wantScope)
			}
		})
	}
}

// restartScopeFlow returns a new server that loads the refresh tokens f.srv
// saved, as after a restart, with additional scopes configured afresh and
// WhoIs returning who.
func (f *scopeFlow) restart(additional []string, who *apitype.WhoIsResponse) *scopeFlow {
	f.t.Helper()
	whois := &whoisRoundTripper{response: who}
	srv := setupTestServer(f.t, &local.Client{Transport: whois})
	srv.stateDir = f.srv.stateDir
	srv.refreshToken = make(map[string]*AuthRequest)
	srv.funnelClients[scopeFlowClientID].RedirectURIs = []string{scopeFlowRedirectURI}
	if err := srv.SetAdditionalScopes(additional); err != nil {
		f.t.Fatal(err)
	}
	if err := srv.LoadRefreshTokens(); err != nil {
		f.t.Fatalf("LoadRefreshTokens: %v", err)
	}
	return &scopeFlow{t: f.t, srv: srv, whois: whois}
}

// TestCustomScopesAcrossRestart checks custom scopes on refresh tokens saved
// to disk and loaded after a restart. The saved grant holds only the granted
// scopes, and the saved WhoIs record has no CapMap, so a refresh must check
// the grant against the fresh WhoIs result.
func TestCustomScopesAcrossRestart(t *testing.T) {
	granted := func() *apitype.WhoIsResponse {
		return refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"scope": testCustomScope})
	}
	ungranted := func() *apitype.WhoIsResponse {
		return refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"role": "admin"})
	}
	const requested = "openid " + testCustomScope

	tests := []struct {
		name          string
		loginWho      func() *apitype.WhoIsResponse
		wantStored    string // scopes of the grant loaded from disk
		afterAdd      []string
		afterWho      func() *apitype.WhoIsResponse
		wantRefreshed string
	}{
		{
			name:          "granted scope kept, checked against fresh WhoIs",
			loginWho:      granted,
			wantStored:    requested,
			afterAdd:      []string{testCustomScope},
			afterWho:      granted,
			wantRefreshed: requested,
		},
		{
			name:          "grant revoked while down",
			loginWho:      granted,
			wantStored:    requested,
			afterAdd:      []string{testCustomScope},
			afterWho:      ungranted,
			wantRefreshed: "openid",
		},
		{
			name:          "scope removed from config while down",
			loginWho:      granted,
			wantStored:    requested,
			afterAdd:      nil,
			afterWho:      granted,
			wantRefreshed: "openid",
		},
		{
			name:          "ungranted scope is not saved and not restored",
			loginWho:      ungranted,
			wantStored:    "openid",
			afterAdd:      []string{testCustomScope},
			afterWho:      granted,
			wantRefreshed: "openid",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newScopeFlow(t, []string{testCustomScope}, tt.loginWho())
			if err := f.srv.LoadRefreshTokens(); err != nil {
				t.Fatalf("LoadRefreshTokens: %v", err)
			}
			tok, _ := f.login(requested)

			f2 := f.restart(tt.afterAdd, tt.afterWho())
			key := hashRefreshToken(tok.RefreshToken)
			stored, ok := f2.srv.refreshToken[key]
			if !ok {
				t.Fatal("refresh token not loaded from disk")
			}
			if got := strings.Join(stored.Scopes, " "); got != tt.wantStored {
				t.Errorf("loaded grant scopes = %q, want %q", got, tt.wantStored)
			}
			if stored.RemoteUser == nil || stored.RemoteUser.CapMap != nil {
				t.Fatalf("loaded grant RemoteUser = %+v, want one without CapMap", stored.RemoteUser)
			}

			tok2, _ := f2.refresh(tok.RefreshToken)
			if got := f2.introspectScope(tok2.AccessToken); got != tt.wantRefreshed {
				t.Errorf("introspect scope after refresh = %q, want %q", got, tt.wantRefreshed)
			}
			if got := strings.Join(f2.srv.refreshToken[hashRefreshToken(tok2.RefreshToken)].Scopes, " "); got != tt.wantRefreshed {
				t.Errorf("new refresh grant scopes = %q, want %q", got, tt.wantRefreshed)
			}

			// What is saved after the refresh is the filtered set too.
			f3 := f2.restart(tt.afterAdd, tt.afterWho())
			if got := strings.Join(f3.srv.refreshToken[hashRefreshToken(tok2.RefreshToken)].Scopes, " "); got != tt.wantRefreshed {
				t.Errorf("saved grant after refresh = %q, want %q", got, tt.wantRefreshed)
			}
		})
	}
}
