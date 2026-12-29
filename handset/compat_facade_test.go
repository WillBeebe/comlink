package handset_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/endpoint"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/clientversion"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type stubBinaryCall struct{}

func (stubBinaryCall) Ready() bool { return true }
func (stubBinaryCall) SendData(context.Context, []byte) (delivery.Envelope, error) {
	return delivery.Accepted("c1", 1), nil
}

func TestCompatFacadeTypeAssignability(t *testing.T) {
	var (
		_ handset.AddressBook              = endpoint.AddressBook{}
		_ endpoint.AddressBook             = handset.AddressBook{}
		_ handset.BinaryCall               = (endpoint.BinaryCall)(nil)
		_ endpoint.BinaryCall              = (handset.BinaryCall)(nil)
		_ handset.BinaryCall               = stubBinaryCall{}
		_ endpoint.BinaryCall              = stubBinaryCall{}
		_ handset.BroadcastResult          = endpoint.BroadcastResult{}
		_ endpoint.BroadcastResult         = handset.BroadcastResult{}
		_ *handset.ChunkAssembler          = (*endpoint.ChunkAssembler)(nil)
		_ *endpoint.ChunkAssembler         = (*handset.ChunkAssembler)(nil)
		_ handset.Config                   = endpoint.Config{}
		_ endpoint.Config                  = handset.Config{}
		_ handset.ConnectOptions           = endpoint.ConnectOptions{}
		_ endpoint.ConnectOptions          = handset.ConnectOptions{}
		_ handset.Contact                  = endpoint.Contact{}
		_ endpoint.Contact                 = handset.Contact{}
		_ handset.DataChannelAbortCode     = endpoint.AbortInvalidFrame
		_ endpoint.DataChannelAbortCode    = handset.AbortInvalidFrame
		_ handset.DataChannelAbortError    = endpoint.DataChannelAbortError{}
		_ endpoint.DataChannelAbortError   = handset.DataChannelAbortError{}
		_ handset.DataChannelFeedResult    = endpoint.DataChannelFeedResult{}
		_ endpoint.DataChannelFeedResult   = handset.DataChannelFeedResult{}
		_ handset.DataChannelOptions       = endpoint.DataChannelOptions{}
		_ endpoint.DataChannelOptions      = handset.DataChannelOptions{}
		_ *handset.DataChannelReassembler  = (*endpoint.DataChannelReassembler)(nil)
		_ *endpoint.DataChannelReassembler = (*handset.DataChannelReassembler)(nil)
		_ *handset.DataChannelSender       = (*endpoint.DataChannelSender)(nil)
		_ *endpoint.DataChannelSender      = (*handset.DataChannelSender)(nil)
		_ handset.DataFrame                = endpoint.DataFrame{}
		_ endpoint.DataFrame               = handset.DataFrame{}
		_ handset.DataFrameKind            = endpoint.DataFrameData
		_ endpoint.DataFrameKind           = handset.DataFrameData
		_ handset.DataHandler              = (endpoint.DataHandler)(nil)
		_ endpoint.DataHandler             = (handset.DataHandler)(nil)
		_ handset.ErrorCode                = endpoint.CodeInvalidConfig
		_ endpoint.ErrorCode               = handset.CodeInvalidConfig
		_ handset.Event                    = endpoint.Event{}
		_ endpoint.Event                   = handset.Event{}
		_ handset.HandsetError             = endpoint.HandsetError{}
		_ endpoint.HandsetError            = handset.HandsetError{}
		_ handset.LiveEvent                = endpoint.LiveEvent{}
		_ endpoint.LiveEvent               = handset.LiveEvent{}
		_ handset.LocalConfig              = endpoint.LocalConfig{}
		_ endpoint.LocalConfig             = handset.LocalConfig{}
		_ *handset.Native                  = (*endpoint.Native)(nil)
		_ *endpoint.Native                 = (*handset.Native)(nil)
		_ *handset.Phone                   = (*endpoint.Phone)(nil)
		_ *endpoint.Phone                  = (*handset.Phone)(nil)
		_ handset.TransportAuth            = endpoint.TransportAuth{}
		_ endpoint.TransportAuth           = handset.TransportAuth{}
	)

	// Alias identity guarantees identical reflect.Type (pointing at endpoint).
	if reflect.TypeOf((*handset.Phone)(nil)) != reflect.TypeOf((*endpoint.Phone)(nil)) {
		t.Fatal("handset.Phone and endpoint.Phone are not identical types")
	}
	if reflect.TypeOf((*handset.LiveEvent)(nil)) != reflect.TypeOf((*endpoint.LiveEvent)(nil)) {
		t.Fatal("handset.LiveEvent and endpoint.LiveEvent are not identical types")
	}
}

func TestCompatFacadeSentinelsAndHandsetError(t *testing.T) {
	sentinels := []struct {
		name string
		h    error
		e    error
	}{
		{"ErrEnvelopeTooLarge", handset.ErrEnvelopeTooLarge, endpoint.ErrEnvelopeTooLarge},
		{"ErrInvalidChunk", handset.ErrInvalidChunk, endpoint.ErrInvalidChunk},
		{"ErrInvalidDataFrame", handset.ErrInvalidDataFrame, endpoint.ErrInvalidDataFrame},
		{"ErrDataMessageTooLarge", handset.ErrDataMessageTooLarge, endpoint.ErrDataMessageTooLarge},
		{"ErrDataBudgetExceeded", handset.ErrDataBudgetExceeded, endpoint.ErrDataBudgetExceeded},
		{"ErrDataTooManyTransfers", handset.ErrDataTooManyTransfers, endpoint.ErrDataTooManyTransfers},
		{"ErrDataDigestMismatch", handset.ErrDataDigestMismatch, endpoint.ErrDataDigestMismatch},
		{"ErrDataChannelClosed", handset.ErrDataChannelClosed, endpoint.ErrDataChannelClosed},
		{"ErrDataChannelAborted", handset.ErrDataChannelAborted, endpoint.ErrDataChannelAborted},
	}
	for _, s := range sentinels {
		if s.h != s.e {
			t.Errorf("%s pointer identity mismatch: handset=%p endpoint=%p", s.name, s.h, s.e)
		}
		if !errors.Is(s.h, s.e) || !errors.Is(s.e, s.h) {
			t.Errorf("%s failed bidirectional errors.Is", s.name)
		}
		wrapped := errors.Join(s.h)
		if !errors.Is(wrapped, s.e) {
			t.Errorf("%s wrapped failed errors.Is", s.name)
		}
	}

	cause := errors.New("boom")
	he := handset.NewError(handset.CodeUnavailable, true, 503, "connect", "down", cause)
	var ee *endpoint.HandsetError
	if !errors.As(he, &ee) || ee.Code != endpoint.CodeUnavailable || !errors.Is(ee, cause) {
		t.Fatalf("errors.As(handset->endpoint) failed: %+v", ee)
	}
	ee2 := endpoint.NewError(endpoint.CodeTimeout, true, 504, "register", "slow", cause)
	var he2 *handset.HandsetError
	if !errors.As(ee2, &he2) || he2.Code != handset.CodeTimeout || !errors.Is(he2, cause) {
		t.Fatalf("errors.As(endpoint->handset) failed: %+v", he2)
	}
	if got := handset.AsError(ee2); got != ee2 {
		t.Fatalf("handset.AsError did not preserve *endpoint.HandsetError identity")
	}
}

func TestCompatFacadeRuntimeCapabilitiesAndVersion(t *testing.T) {
	caps := handset.RuntimeCapabilities()
	var _ *mcp.ClientCapabilities = caps
	if caps == nil || caps.Experimental == nil {
		t.Fatalf("RuntimeCapabilities returned nil or empty experimental map: %+v", caps)
	}
	evCap, ok := caps.Experimental[endpoint.EventCapability].(map[string]int)
	if !ok || evCap["version"] != endpoint.EventVersion {
		t.Fatalf("unexpected %s capability: %#v", endpoint.EventCapability, caps.Experimental[endpoint.EventCapability])
	}
	outCap, ok := caps.Experimental[delivery.Capability].(map[string]int)
	if !ok || outCap["version"] != delivery.Version {
		t.Fatalf("unexpected %s capability: %#v", delivery.Capability, caps.Experimental[delivery.Capability])
	}
	if handset.EventCapability != endpoint.EventCapability ||
		handset.EventNotification != endpoint.EventNotification ||
		handset.EventVersion != endpoint.EventVersion {
		t.Fatal("event constants diverged between handset and endpoint")
	}

	if handset.Version != clientversion.Source {
		t.Fatalf("handset.Version = %q, want %q", handset.Version, clientversion.Source)
	}
	orig := handset.Version
	t.Cleanup(func() { handset.Version = orig })
	handset.Version = "test-override"
	if handset.Version != "test-override" {
		t.Fatalf("handset.Version is not mutable: got %q", handset.Version)
	}
}

func TestCompatFacadeForwardingSmoke(t *testing.T) {
	if handset.IsChunk([]byte(handset.ChunkMagic)) != endpoint.IsChunk([]byte(endpoint.ChunkMagic)) {
		t.Fatal("IsChunk mismatch")
	}
	frame, err := handset.EncodeCreditFrame(7)
	if err != nil {
		t.Fatalf("EncodeCreditFrame: %v", err)
	}
	if !handset.IsDataChannelV2Frame(frame) {
		t.Fatal("IsDataChannelV2Frame returned false for credit frame")
	}
	decoded, err := endpoint.DecodeDataFrame(frame)
	if err != nil || decoded.Kind != handset.DataFrameCredit || decoded.Credits != 7 {
		t.Fatalf("DecodeDataFrame mismatch: %+v err=%v", decoded, err)
	}
	if ca := handset.NewChunkAssembler(); ca == nil {
		t.Fatal("NewChunkAssembler returned nil")
	}
	if reasm := handset.NewDataChannelReassembler(handset.DataChannelOptions{}); reasm == nil {
		t.Fatal("NewDataChannelReassembler returned nil")
	}
	if sender := handset.NewDataChannelSender(handset.DataChannelOptions{}); sender == nil {
		t.Fatal("NewDataChannelSender returned nil")
	}
	var bc handset.BinaryCall = stubBinaryCall{}
	if !bc.Ready() {
		t.Fatal("BinaryCall.Ready returned false")
	}
	env, err := bc.SendData(context.Background(), []byte("ok"))
	if err != nil || env.Outcome != delivery.SwitchAccepted {
		t.Fatalf("BinaryCall.SendData = (%+v, %v)", env, err)
	}
}
