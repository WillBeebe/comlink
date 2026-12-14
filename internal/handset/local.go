package handset

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/comlink/internal/introduction"
	"github.com/WillBeebe/nexum/v3/circuit"
)

// LocalConfig is an explicit, bilateral routing policy. A missing or refusing
// local peer must never cause a packet or directory lookup to leave the host.
type LocalConfig struct {
	Dir   string   `json:"dir"`
	Peers []string `json:"peers"`
	Only  bool     `json:"only"`
}

func privateLocal(path string, dir bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(path) || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || (dir && !st.IsDir()) || (!dir && (!st.Mode().IsRegular() || st.Size() > 65536)) {
		return errors.New("local pairing requires private, owner-controlled absolute paths")
	}
	return nil
}

func LoadLocalConfig(path string) (*LocalConfig, error) {
	if path == "" {
		return nil, nil
	}
	if err := privateLocal(path, false); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg LocalConfig
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid local pairing file")
	}
	if err = cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}
func (cfg LocalConfig) validate() error {
	if len(cfg.Peers) == 0 {
		return errors.New("local peers required")
	}
	for _, peer := range cfg.Peers {
		if n, err := contactNumber(peer); err != nil || n != peer {
			return errors.New("invalid local peer")
		}
	}
	return privateLocal(cfg.Dir, true)
}

type localService struct {
	dir      string
	only     bool
	peers    map[string]bool
	listener net.Listener
	release  func()
	once     sync.Once
	profile  atomic.Pointer[introduction.Profile]
	active   atomic.Bool
}

func (s *localService) close() { s.once.Do(func() { s.listener.Close(); s.release() }) }
func (s *localService) path(number string) string {
	id := sha256.Sum256([]byte(number))
	return filepath.Join(s.dir, fmt.Sprintf("%x.sock", id[:16]))
}
func (p *Phone) routeLocal(to string) bool {
	return p.local != nil && (p.local.only || p.local.peers[to])
}

func (p *Phone) prepareLocal(cfg LocalConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	s := &localService{dir: cfg.Dir, peers: map[string]bool{}, only: cfg.Only}
	for _, n := range cfg.Peers {
		if n == p.Config.Credential.Number {
			return errors.New("cannot pair with self")
		}
		s.peers[n] = true
	}
	s.profile.Store(p.Config.Introduction)
	path := s.path(p.Config.Credential.Number)
	release, err := leaseProfile(path)
	if err != nil {
		return err
	}
	if st, e := os.Lstat(path); e == nil && st.Mode()&os.ModeSocket != 0 {
		if err = os.Remove(path); err != nil {
			release()
			return err
		}
	}
	s.listener, err = net.Listen("unix", path)
	if err != nil {
		release()
		return err
	}
	s.release = release
	p.local = s
	return nil
}

func (p *Phone) startLocal() {
	s := p.local
	s.active.Store(true)
	slots := make(chan struct{}, p.effectiveMaxCalls()+8)
	go func() {
		for {
			conn, err := s.listener.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots; conn.Close() }()
					link, err := p.handshake(conn, "")
					if err == nil {
						link.read(p, "")
					}
				}()
			default:
				conn.Close()
			}
		}
	}()
}

type localLink struct {
	net.Conn
	scanner  *bufio.Scanner
	peer     circuit.Credential
	profile  introduction.Profile
	epoch    string
	mu       sync.Mutex
	receipts chan string
	done     chan struct{}
}
type hello struct{ Number, Nonce string }
type proof struct {
	Credential circuit.Credential
	Intro      *introduction.Signed
}
type frame struct {
	Packet *circuit.Packet `json:"packet,omitempty"`
	Ack    string          `json:"ack,omitempty"`
}

func (l *localLink) next(out any) error {
	if !l.scanner.Scan() {
		return io.EOF
	}
	return json.Unmarshal(l.scanner.Bytes(), out)
}

// Both fresh challenges, role and numbers are bound to the introduction
// signature. No encrypted circuit is opened from a socket pathname alone.
func (p *Phone) handshake(c net.Conn, want string) (*localLink, error) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	l := &localLink{Conn: c, scanner: bufio.NewScanner(c), receipts: make(chan string, 1), done: make(chan struct{})}
	l.scanner.Buffer(nil, 256<<10)
	self := hello{p.Config.Credential.Number, circuit.RandomID()}
	var peer hello
	enc := json.NewEncoder(c)
	if enc.Encode(self) != nil || l.next(&peer) != nil || !p.local.peers[peer.Number] || len(peer.Nonce) != 64 || (want != "" && peer.Number != want) {
		return nil, circuit.ErrInvalid
	}
	caller, callee := self, peer
	if want == "" {
		caller, callee = peer, self
	}
	transcript, _ := json.Marshal([2]hello{caller, callee})
	l.epoch = circuit.SessionEpoch("github.com/WillBeebe/comlink/local/v1/" + string(transcript))
	var profile introduction.Profile
	if v := p.local.profile.Load(); v != nil {
		profile = *v
	}
	intro, err := introduction.Sign(p.Config.Identity, self.Number, "local/v1/"+l.epoch, profile)
	if err != nil {
		return nil, err
	}
	var other proof
	if enc.Encode(proof{p.Config.Credential, intro}) != nil || l.next(&other) != nil || other.Credential.Number != peer.Number || other.Credential.Admitted(p.Config.Roots) != nil || other.Intro == nil || other.Intro.Session != intro.Session || !other.Intro.Verify(other.Credential) {
		return nil, circuit.ErrInvalid
	}
	l.peer, l.profile = other.Credential, other.Intro.Profile
	if want != "" {
		c.SetDeadline(time.Time{})
	}
	return l, nil
}
func (p *Phone) openLocal(ctx context.Context, to string) (*localLink, error) {
	if !p.local.peers[to] || !p.Connected() {
		return nil, errors.New("peer is not locally paired")
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", p.local.path(to))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	l, err := p.handshake(conn, to)
	if !stop() || err != nil {
		conn.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return l, nil
}

func (l *localLink) write(f frame) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return json.NewEncoder(l.Conn).Encode(f)
}
func (l *localLink) ack(packet circuit.Packet) error { return l.write(frame{Ack: packet.Hash()}) }

// Only acknowledge a frame after the receiving handset validates and applies
// it. A lost acknowledgement leaves delivery unknown and closes this link.
func (l *localLink) submit(ctx context.Context, pkt circuit.Packet) (delivery.Envelope, error) {
	err := l.write(frame{Packet: &pkt})
	if err == nil {
		select {
		case receipt := <-l.receipts:
			if receipt == pkt.Hash() {
				return delivery.Accepted(pkt.Call, pkt.Seq), nil
			}
			err = circuit.ErrInvalid
		case <-l.done:
			select {
			case receipt := <-l.receipts:
				if receipt == pkt.Hash() {
					return delivery.Accepted(pkt.Call, pkt.Seq), nil
				}
			default:
			}
			err = io.EOF
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(6 * time.Second):
			err = context.DeadlineExceeded
		}
	}
	l.Close()
	env := delivery.Local(delivery.Unknown, pkt.Call, pkt.Seq, err)
	return env, delivery.Wrap(env, err)
}

func (l *localLink) read(p *Phone, id string) {
	defer func() {
		l.Close()
		close(l.done)
		if id != "" {
			p.receiveFrom(Event{Type: "closed", Call: id}, l)
		}
	}()
	for {
		var f frame
		if l.next(&f) != nil {
			return
		}
		if f.Packet == nil {
			if id == "" || f.Ack == "" {
				return
			}
			select {
			case l.receipts <- f.Ack:
			default:
				return
			}
			continue
		}
		pkt := *f.Packet
		if f.Ack != "" || pkt.From != l.peer.Number || pkt.To != p.Config.Credential.Number || pkt.Epoch != l.epoch {
			return
		}
		event := Event{Type: pkt.Type, Packet: pkt}
		if id == "" {
			st, err := circuit.Open(l.peer, p.Config.Credential, pkt)
			if err != nil {
				return
			}
			id = pkt.Call
			event.Type = "ring"
			event.State = &st
			l.SetDeadline(time.Time{})
		} else if pkt.Call != id || (pkt.Type != "say" && pkt.Type != "agree" && pkt.Type != "answer" && pkt.Type != "hangup" && pkt.Type != "reject") {
			return
		}
		p.receiveFrom(event, l)
		p.mu.Lock()
		call := p.calls[id]
		p.mu.Unlock()
		if call == nil || call.link != l {
			return
		}
	}
}

func (p *Phone) dialLocal(ctx context.Context, to string) (delivery.Envelope, error) {
	fail := func(err error) (delivery.Envelope, error) {
		env := delivery.Local(delivery.NotSubmitted, "", 0, err)
		return env, delivery.Wrap(env, err)
	}
	link, err := p.openLocal(ctx, to)
	if err != nil {
		return fail(err)
	}
	key, err := circuit.Ephemeral()
	if err != nil {
		link.Close()
		return fail(err)
	}
	pkt := circuit.Packet{Kind: "comlink.circuit", Call: circuit.RandomID(), Epoch: link.epoch, From: p.Config.Credential.Number, To: to, Type: "dial", Seq: 1, Key: key.PublicKey().Bytes()}
	pkt.Sign(p.Config.Identity)
	state, err := circuit.Open(p.Config.Credential, link.peer, pkt)
	if err != nil {
		link.Close()
		return fail(err)
	}
	if err := p.reserveDial(pkt.Call, &liveCall{State: state, Private: key, link: link}); err != nil {
		link.Close()
		return fail(err)
	}
	go link.read(p, pkt.Call)
	return link.submit(ctx, pkt)
}
