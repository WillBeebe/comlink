// Package media fans verified Nexum audio frames out to the live listeners
// admitted by a room host. It owns no connections, storage or signing keys.
package media

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	maxEndpoints = 64 // per role, including duplex participants in both
	maxDepth     = 256
)

var (
	errParameters = errors.New("media: invalid room, depth or participant")
	errDuplicate  = errors.New("media: already connected")
	errCapacity   = errors.New("media: room full")
	errSource     = errors.New("media: source disconnected")
)

// Mux handles one room. A participant uses the same opaque ID for its
// subscription and source to avoid hearing its own track. Methods are safe
// for concurrent use. Callers retain ownership of keys and frames.
type Mux struct {
	room  string
	depth int

	mu        sync.RWMutex
	sources   map[string]*publisher
	listeners map[string]bool
	join      uint64
}

type publisher struct {
	mu       sync.Mutex // orders verification and delivery on this track only
	receiver *nex.AudioReceiver
	track    string
	lanes    map[string]*lane // membership guarded by Mux.mu
}

// Each lane is a private ring of references to immutable, mux-owned frames.
type lane struct {
	joined  uint64
	mu      sync.Mutex
	frames  []*nex.SignedPacket
	head    int
	count   int
	dropped uint64
}

func validID(id string) bool {
	return len(id) > 0 && len(id) <= 128 && utf8.ValidString(id) &&
		strings.IndexFunc(id, unicode.IsControl) < 0 && strings.IndexFunc(id, unicode.IsSpace) < 0
}

// New creates an empty live room. Depth is the number of 20 ms frames
// retained per listener and source, from 1 to 256 inclusive.
func New(room string, depth int) (*Mux, error) {
	if !validID(room) || depth < 1 || depth > maxDepth {
		return nil, errParameters
	}
	return &Mux{
		room: room, depth: depth,
		sources: make(map[string]*publisher), listeners: make(map[string]bool),
	}, nil
}

// Subscribe starts a fresh listener with no previous audio or drop counts.
func (m *Mux) Subscribe(listener string) error {
	if !validID(listener) {
		return errParameters
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listeners[listener] {
		return errDuplicate
	}
	if len(m.listeners) >= maxEndpoints {
		return errCapacity
	}
	m.join++
	m.listeners[listener] = true
	for id, s := range m.sources {
		if id != listener {
			s.lanes[listener] = &lane{joined: m.join}
		}
	}
	return nil
}

// Unsubscribe discards all queued audio for the listener.
func (m *Mux) Unsubscribe(listener string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.listeners, listener)
	for _, s := range m.sources {
		delete(s.lanes, listener)
	}
}

// Register pins a fresh source and track to this room. Use a new track ID
// after reconnecting, since disconnected streams have no retained state.
func (m *Mux) Register(source string, pub nex.Public, track nex.AudioTrack) error {
	if !validID(source) || track.Room != m.room {
		return errParameters
	}
	receiver, err := nex.NewAudioReceiver(pub, track)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sources[source] != nil {
		return errDuplicate
	}
	for _, s := range m.sources {
		if s.track == track.Track {
			return errDuplicate
		}
	}
	if len(m.sources) >= maxEndpoints {
		return errCapacity
	}
	s := &publisher{receiver: receiver, track: track.Track, lanes: make(map[string]*lane)}
	for listener := range m.listeners {
		if listener != source {
			s.lanes[listener] = &lane{}
		}
	}
	m.sources[source] = s
	return nil
}

// Unregister discards the receiver and every queue for this source.
func (m *Mux) Unregister(source string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sources, source)
}

func own(pkt nex.SignedPacket) nex.SignedPacket {
	pkt.PayloadBytes = slices.Clone(pkt.PayloadBytes)
	pkt.Signature = slices.Clone(pkt.Signature)
	return pkt
}

// Publish verifies once per source packet and never waits for a listener
// to consume audio. Slow listeners lose only their own oldest frame on
// this track. No frame is retained for a listener that joins later.
func (m *Mux) Publish(source string, pkt nex.SignedPacket) error {
	m.mu.RLock()
	s, joined := m.sources[source], m.join
	m.mu.RUnlock()
	if s == nil {
		return errSource
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.receiver.Accept(pkt); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.sources[source] != s {
		return errSource
	}
	if len(s.lanes) != 0 {
		frame := own(pkt)
		for _, q := range s.lanes {
			if q.joined <= joined {
				q.push(&frame, m.depth)
			}
		}
	}
	return nil
}

func (q *lane) push(pkt *nex.SignedPacket, depth int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.frames == nil {
		q.frames = make([]*nex.SignedPacket, depth)
	}
	q.frames[(q.head+q.count)%depth] = pkt
	if q.count == depth {
		q.head = (q.head + 1) % depth
		q.dropped++
	} else {
		q.count++
	}
}

func (m *Mux) lookup(listener, source string) *lane {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if s := m.sources[source]; s != nil {
		return s.lanes[listener]
	}
	return nil
}

// Read returns an independently owned copy of the next queued frame or
// false immediately for an empty, disconnected or self-directed lane.
func (m *Mux) Read(listener, source string) (nex.SignedPacket, bool) {
	q := m.lookup(listener, source)
	if q == nil {
		return nex.SignedPacket{}, false
	}
	q.mu.Lock()
	if q.count == 0 {
		q.mu.Unlock()
		return nex.SignedPacket{}, false
	}
	frame := q.frames[q.head]
	q.frames[q.head] = nil
	q.head = (q.head + 1) % len(q.frames)
	q.count--
	q.mu.Unlock()
	return own(*frame), true
}

// Dropped counts lane-local queue overflows since the two endpoints joined.
func (m *Mux) Dropped(listener, source string) uint64 {
	q := m.lookup(listener, source)
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}
