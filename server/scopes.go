// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// scopeGrantClaim is the extraClaims key in the tailscale.com/cap/tsidp
// grant that lists the additional scopes a user may be issued. Its value is
// a space-delimited string or a list of strings.
const scopeGrantClaim = "scope"

// isStandardScope reports whether scope is one of the scopes tsidp supports
// without configuration (openIDSupportedScopes). These need no grant.
func isStandardScope(scope string) bool {
	return slices.Contains(openIDSupportedScopes.AsSlice(), scope)
}

// validScopeToken reports whether scope is a valid scope-token as defined
// by RFC 6749 section 3.3: one or more of %x21 / %x23-5B / %x5D-7E, which
// is printable ASCII except space, double quote and backslash.
func validScopeToken(scope string) bool {
	if scope == "" {
		return false
	}
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ParseAdditionalScopes parses the space-separated value of the
// -additional-scopes flag. Duplicates are removed. It returns an error for a
// value that is not a valid RFC 6749 scope-token, or one that names a
// standard scope (openid, email, profile, offline_access), since those are
// always supported and cannot be gated by a grant.
func ParseAdditionalScopes(v string) ([]string, error) {
	var scopes []string
	for _, scope := range strings.Fields(v) {
		if !validScopeToken(scope) {
			return nil, fmt.Errorf("invalid scope %q", scope)
		}
		if isStandardScope(scope) {
			return nil, fmt.Errorf("scope %q is a standard scope and is always supported", scope)
		}
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	return scopes, nil
}

// SetAdditionalScopes sets the custom scopes tsidp accepts and advertises in
// addition to the standard ones. A custom scope is only issued to a user
// whose tailscale.com/cap/tsidp grant lists it in extraClaims "scope".
//
// It must be called before the server starts handling requests.
func (s *IDPServer) SetAdditionalScopes(scopes []string) error {
	parsed, err := ParseAdditionalScopes(strings.Join(scopes, " "))
	if err != nil {
		return err
	}
	s.additionalScopes = parsed
	return nil
}

// supportedScopes returns the standard scopes followed by the configured
// additional scopes.
func (s *IDPServer) supportedScopes() views.Slice[string] {
	if len(s.additionalScopes) == 0 {
		return openIDSupportedScopes
	}
	return views.SliceOf(slices.Concat(openIDSupportedScopes.AsSlice(), s.additionalScopes))
}

// isAdditionalScope reports whether scope is a configured additional scope.
func (s *IDPServer) isAdditionalScope(scope string) bool {
	return slices.Contains(s.additionalScopes, scope)
}

// scopesGrantedByRules returns the scopes listed in extraClaims "scope" of
// the given grant rules. Values that are not strings are ignored.
func scopesGrantedByRules(rules []capRule) map[string]bool {
	granted := make(map[string]bool)
	for _, rule := range rules {
		raw, ok := rule.ExtraClaims[scopeGrantClaim]
		if !ok {
			continue
		}
		var vals []string
		switch v := raw.(type) {
		case string:
			vals = strings.Fields(v)
		case []string:
			vals = v
		case []any:
			for _, item := range v {
				str, ok := item.(string)
				if !ok {
					slog.Warn("ignoring non-string value in extraClaims scope grant", slog.Any("value", item))
					continue
				}
				// Accept "a b" inside a list too, as it is how scope is
				// written everywhere else.
				vals = append(vals, strings.Fields(str)...)
			}
		default:
			slog.Warn("ignoring extraClaims scope grant that is not a string or list of strings",
				slog.String("type", fmt.Sprintf("%T", v)))
		}
		for _, scope := range vals {
			granted[scope] = true
		}
	}
	return granted
}

// grantScopes returns the scopes from requested that may be issued to who,
// in the order requested. Standard scopes are always kept. An additional
// scope is kept only if it is currently configured and who's
// tailscale.com/cap/tsidp grant lists it in extraClaims "scope"; any other
// scope is dropped.
//
// The grant is read from who.CapMap, the capabilities of the user's node
// toward tsidp, and never from the request context, so requests from
// loopback (which addGrantAccessContext trusts for the admin UI) cannot gain
// a scope.
func (s *IDPServer) grantScopes(requested []string, who *apitype.WhoIsResponse) ([]string, error) {
	granted := make([]string, 0, len(requested))
	var allowed map[string]bool
	for _, scope := range requested {
		if isStandardScope(scope) {
			granted = append(granted, scope)
			continue
		}
		if !s.isAdditionalScope(scope) {
			slog.Info("dropping unsupported scope", slog.String("scope", scope))
			continue
		}
		if allowed == nil {
			if who == nil {
				return nil, fmt.Errorf("no user to check scope %q against", scope)
			}
			rules, err := tailcfg.UnmarshalCapJSON[capRule](who.CapMap, tailcfg.PeerCapabilityTsIDP)
			if err != nil {
				return nil, fmt.Errorf("failed to unmarshal capability: %w", err)
			}
			allowed = scopesGrantedByRules(rules)
		}
		if !allowed[scope] {
			login := ""
			if who.UserProfile != nil {
				login = who.UserProfile.LoginName
			}
			slog.Info("dropping scope not granted to user",
				slog.String("scope", scope),
				slog.String("user", login))
			continue
		}
		granted = append(granted, scope)
	}
	return granted, nil
}

// claimRules returns the rules whose extraClaims are merged into the ID
// token and /userinfo. When additional scopes are configured, extraClaims
// "scope" is a grant list read by grantScopes, not a claim about the user,
// so it is left out: otherwise the ID token would claim scopes the client
// did not request or was not granted. Without additional scopes the rules
// are returned unchanged.
func (s *IDPServer) claimRules(rules []capRule) []capRule {
	if len(s.additionalScopes) == 0 {
		return rules
	}
	out := make([]capRule, len(rules))
	for i, rule := range rules {
		out[i] = rule
		if _, ok := rule.ExtraClaims[scopeGrantClaim]; !ok {
			continue
		}
		extra := make(map[string]any, len(rule.ExtraClaims))
		for k, v := range rule.ExtraClaims {
			if k != scopeGrantClaim {
				extra[k] = v
			}
		}
		out[i].ExtraClaims = extra
	}
	return out
}
