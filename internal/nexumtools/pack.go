// Package nexumtools registers the Nexum agreement, Accord, handoff, and v3
// verification MCP tools on a handset MCP server and binds them to an encrypted
// per-profile agreement session through handset's ToolPack and data hooks.
package nexumtools

import (
	"context"
	"errors"
	"sync"

	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/handsetmcp"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// AgreementWirePrefix matches all versioned Nexum agreement envelopes
// (comlink-agreement-v1\n, comlink-agreement-v2\n, comlink-agreement-v3\n).
const AgreementWirePrefix = "comlink-agreement-v"

var errPersistentProfileRequired = errors.New("persistent profile required for agreements")

// Pack implements handsetmcp.ToolPack for the 19 Nexum agreement MCP tools.
// Construct a distinct Pack for each handset MCP server instance.
type Pack struct {
	heightFn func() uint64

	mu   sync.Mutex
	sess *session.Session
}

var _ handsetmcp.ToolPack = (*Pack)(nil)

// New returns a Pack that opens an agreement session beside the handset's
// profile on first connect, optionally applying heightFn for v2 agreements.
func New(heightFn func() uint64) *Pack {
	return &Pack{heightFn: heightFn}
}

// RegisterTools adds all 19 agreement, Accord, handoff, and v3 tools to server.
func (p *Pack) RegisterTools(server *mcp.Server, get func() (*handset.Phone, error)) {
	addAgreementTools(server, get, p.session)
}

// OnConnect opens (once per server lifetime) the profile's agreement session
// and attaches the incoming data handler for AgreementWirePrefix on phone.
func (p *Pack) OnConnect(_ context.Context, phone *handset.Phone, cfg handset.Config, profile string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if profile != "" && p.sess == nil {
		sess, err := session.Open(profile, cfg.Identity, cfg.Credential.Number)
		if err != nil {
			return err
		}
		if p.heightFn != nil {
			sess.SetHeight(p.heightFn)
		}
		p.sess = sess
	}
	sess := p.sess
	if sess == nil {
		// Claim the prefix on ephemeral handsets so legacy "say" agreement
		// envelopes are dropped rather than surfaced as speech.
		phone.HandleData(AgreementWirePrefix, func(string, nex.Public, []byte) (string, error) {
			return "", errPersistentProfileRequired
		})
		return nil
	}
	AttachSession(phone, sess)
	return nil
}

// OnClose releases the Pack's reference to the agreement session on server exit.
func (p *Pack) OnClose() error {
	p.mu.Lock()
	p.sess = nil
	p.mu.Unlock()
	return nil
}

func (p *Pack) session() *session.Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sess
}

// AttachSession binds an existing session.Session to phone's incoming
// comlink-agreement-v* data channel, emitting "agreement" events on verified
// envelopes and dropping rejected payloads without closing the call.
func AttachSession(phone *handset.Phone, sess *session.Session) {
	if phone == nil {
		return
	}
	if sess == nil {
		phone.HandleData(AgreementWirePrefix, nil)
		return
	}
	phone.HandleData(AgreementWirePrefix, func(_ string, sender nex.Public, payload []byte) (string, error) {
		if _, _, err := sess.IncomingWithAck(payload, sender); err != nil {
			return "", err
		}
		return "agreement", nil
	})
}
