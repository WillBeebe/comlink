// Package introduction holds public, self-described identity metadata, not speech.
package introduction

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/circuit"
)

const DomainPrefix = "github.com/WillBeebe/comlink/introduction/v1"

type Profile struct {
	Name string `json:"name"`
	Bio  string `json:"bio"`
}

func (p Profile) Valid() bool {
	if !utf8.ValidString(p.Name) || !utf8.ValidString(p.Bio) || utf8.RuneCountInString(p.Name) > 64 || utf8.RuneCountInString(p.Bio) > 280 {
		return false
	}
	for _, s := range []string{p.Name, p.Bio} {
		for _, r := range s {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return false
			}
		}
	}
	return true
}

type Signed struct {
	Profile   Profile `json:"profile"`
	Session   string  `json:"session"`
	Signature []byte  `json:"signature"`
}

func (s Signed) wire(number string) []byte {
	raw, _ := json.Marshal(struct {
		Number  string  `json:"number"`
		Session string  `json:"session"`
		Profile Profile `json:"profile"`
	}{number, s.Session, s.Profile})
	return append([]byte(DomainPrefix+"\x00"), raw...)
}
func Sign(owner circuit.Identity, number, session string, p Profile) (*Signed, error) {
	if !p.Valid() || session == "" || len(session) > 256 {
		return nil, errors.New("invalid public introduction")
	}
	if _, e := owner.Public(); e != nil {
		return nil, e
	}
	s := &Signed{Profile: p, Session: session}
	s.Signature = ed25519.Sign(owner.Signing, s.wire(number))
	return s, nil
}
func (s Signed) Verify(c circuit.Credential) bool {
	return c.Owner.Validate() == nil && s.Profile.Valid() && s.Session != "" && len(s.Session) <= 256 && ed25519.Verify(c.Owner.Signing, s.wire(c.Number), s.Signature)
}
