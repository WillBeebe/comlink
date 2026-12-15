package handsetmcp

import (
	"context"
	"os"
	"time"

	"github.com/WillBeebe/comlink/handset"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func ServePublic(ctx context.Context, path, roots, endpoint, ca string) error {
	return ServePublicWithMaxCalls(ctx, path, roots, endpoint, ca, handset.DefaultMaxCalls)
}

func ServePublicWithMaxCalls(ctx context.Context, path, roots, endpoint, ca string, maxCalls int) error {
	return ServePaired(ctx, path, roots, endpoint, ca, maxCalls, nil)
}

// ServePaired uses existing enrolled identities when explicitly running offline.
func ServePaired(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *handset.LocalConfig) error {
	return ServePairedWithHeightAndAuth(ctx, path, roots, endpoint, ca, maxCalls, local, nil, handset.TransportAuth{})
}

// ServePairedWithHeight lets a paired host configure paired serving; pass
// nexumtools.New(height) via ServePairedWithOptions to enable agreement tools.
func ServePairedWithHeight(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *handset.LocalConfig, height func() uint64) error {
	return ServePairedWithHeightAndAuth(ctx, path, roots, endpoint, ca, maxCalls, local, height, handset.TransportAuth{})
}

// ServePairedWithAuth serves the local handset MCP session with optional
// reverse-proxy transport authentication.
func ServePairedWithAuth(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *handset.LocalConfig, auth handset.TransportAuth) error {
	return ServePairedWithHeightAndAuth(ctx, path, roots, endpoint, ca, maxCalls, local, nil, auth)
}

// ServePairedWithHeightAndAuth is retained for compatibility; pass
// nexumtools.New(height) via ServePairedWithOptions to enable agreement tools.
func ServePairedWithHeightAndAuth(ctx context.Context, path, roots, endpoint, ca string, maxCalls int, local *handset.LocalConfig, _ func() uint64, auth handset.TransportAuth) error {
	return ServePairedWithOptions(ctx, path, roots, endpoint, ca, ServeOptions{
		MaxCalls: maxCalls,
		Local:    local,
		Auth:     auth,
	})
}

// ServePairedWithOptions serves the local handset MCP session using opts.
func ServePairedWithOptions(ctx context.Context, path, roots, endpoint, ca string, opts ServeOptions) error {
	if err := opts.Auth.Validate(); err != nil {
		return err
	}
	audience, err := opts.Auth.ResolveAudience(endpoint)
	if err != nil {
		return err
	}
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	return serveProviderWithServeOptions(ctx, func(ctx context.Context) (handset.Config, string, time.Time, error) {
		if release == nil {
			var err error
			release, err = handset.LeaseProfile(path)
			if err != nil {
				return handset.Config{}, "", time.Time{}, err
			}
		}
		if opts.Local != nil && opts.Local.Only {
			if _, err := os.Lstat(path); err != nil {
				return handset.Config{}, "", time.Time{}, err
			}
			cfg, err := handset.PublicProfile(path, roots, audience)
			cfg.Local = opts.Local
			return cfg, "", time.Time{}, err
		}
		cfg, tok, exp, err := handset.EnrollWithExpiry(ctx, path, roots, endpoint, ca, opts.Auth)
		cfg.Local = opts.Local
		return cfg, tok, exp, err
	}, func(ctx context.Context, cfg handset.Config) (string, time.Time, error) {
		return handset.RefreshWithAuth(ctx, cfg, endpoint, ca, opts.Auth)
	}, endpoint, ca, &mcp.IOTransport{Reader: os.Stdin, Writer: os.Stdout}, opts, path)
}
