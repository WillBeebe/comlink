// Package clientversion identifies the native handset's wire and receiver
// capabilities. A version string alone cannot distinguish legacy clients.
package clientversion

import (
	"github.com/WillBeebe/comlink/admission"
	"github.com/WillBeebe/comlink/introduction"
)

const Source = "1.6.0"

type Protocol struct {
	AdmissionDomain    string `json:"admission_domain"`
	IntroductionDomain string `json:"introduction_domain"`
	AgreementVersion   int    `json:"agreement_version"`
	ManagedReceiver    int    `json:"managed_receiver"`
}

type Info struct {
	Protocol
	Version    string `json:"version"`
	Events     int    `json:"events"`
	ClientOnly bool   `json:"client_only"`
}

func Current(version string) Info {
	return Info{
		Version: version, Events: 1, ClientOnly: true,
		Protocol: Protocol{
			AdmissionDomain: admission.DomainPrefix, IntroductionDomain: introduction.DomainPrefix,
			AgreementVersion: 3, ManagedReceiver: 1,
		},
	}
}
