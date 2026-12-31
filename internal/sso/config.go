// Package sso signs people in through an OpenID Connect identity provider.
//
// It uses the authorization code flow with PKCE, which is the one flow in which nothing the
// browser carries is worth stealing: the code is of no use without the verifier, and without
// the client secret where there is one. What the provider says about somebody is read from
// the ID token, whose signature, issuer, audience, age and nonce are all checked, and from
// the user information endpoint for what the token leaves out.
//
// The provider is somebody else's server and its answers are input like any other. They are
// bounded in size, and every address in them is held to the same rules as the one that an
// administrator typed.
package sso

// Config is what only whoever runs the server may decide.
type Config struct {
	// AllowHosts names providers that may be on this machine itself or speak plain HTTP. For
	// a trial with a provider on the same host; elsewhere it gives the client secret and
	// everybody's sign-in to whoever is on the wire.
	AllowHosts []string `yaml:"allow_hosts"`
	// CAFile is a PEM file of further certificate authorities to believe, for a provider
	// whose certificate was issued by the organisation's own.
	CAFile string `yaml:"ca_file"`
}
