package comlinkgo

import (
	"context"
	"time"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/handset"
)

// ConnectInProcess acquires the exclusive single-owner profile lease, enrolls
// (or refreshes) the local profile, and opens an in-process handset.Phone
// without spawning a separate `comlink mcp` subprocess.
// Call the returned cleanup function when shutting down to close the phone and
// release the profile lease.
func ConnectInProcess(
	ctx context.Context,
	profilePath, rootsPath, endpoint, caFile string,
	maxCalls int,
	onEvent func(handset.Event),
	auth handset.TransportAuth,
) (*handset.Phone, func(), error) {
	release, err := handset.LeaseProfile(profilePath)
	if err != nil {
		return nil, nil, err
	}
	cfg, token, expiresAt, err := handset.EnrollWithExpiry(ctx, profilePath, rootsPath, endpoint, caFile, auth)
	if err != nil {
		release()
		return nil, nil, err
	}
	phone, err := handset.ConnectWithOptions(ctx, cfg, endpoint, token, caFile, onEvent, handset.ConnectOptions{
		MaxCalls:       maxCalls,
		TokenExpiresAt: expiresAt,
		TransportAuth:  auth,
		TokenRefresh: func(rctx context.Context) (string, time.Time, error) {
			return handset.RefreshWithAuth(rctx, cfg, endpoint, caFile, auth)
		},
	})
	if err != nil {
		release()
		return nil, nil, err
	}
	return phone, func() {
		phone.Close()
		release()
	}, nil
}

// SendStructuredData sends an encrypted data payload (e.g. a prefixed protocol
// or application envelope) over an answered call using handset.Phone.SendData.
func SendStructuredData(ctx context.Context, phone *handset.Phone, callID string, payload []byte) (delivery.Envelope, error) {
	return phone.SendData(ctx, callID, payload)
}
