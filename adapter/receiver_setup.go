package adapter

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/WillBeebe/comlink/handset"
)

const receiverSettings = "managed-receiver.json"

// ManagedConfig contains paths and a test number only. Model credentials stay
// in the approved key file. No environment fallback selects a provider.
func ManagedConfig(state string) (ReceiverConfig, error) {
	cfg := ReceiverConfig{State: state}
	value, err := ReadPrivate(filepath.Join(state, receiverSettings))
	if err != nil {
		return cfg, err
	}
	cfg.ReceiverConfig, _ = value["receiver_config"].(string)
	number, ok := value["test_number"].(string)
	if !ok || !filepath.IsAbs(cfg.ReceiverConfig) || (number != "" && !numberRe.MatchString(number)) {
		return cfg, &ManagedError{Code: "invalid_receiver_settings"}
	}
	cfg.TestNumber = number
	return cfg, nil
}

// PrepareReceiver is local only. The caller holds LockReceiver and the handset
// profile lease. A new ledger requires an explicitly supplied private config.
// A missing ledger on a previously configured receiver is an error.
func PrepareReceiver(state, configPath, testNumber string) error {
	previous, err := ManagedConfig(state)
	first := errors.Is(err, os.ErrNotExist)
	if err != nil && !first {
		return err
	}
	if configPath == "" {
		configPath = previous.ReceiverConfig
	}
	if !filepath.IsAbs(configPath) {
		return &ManagedError{Code: "approved_receiver_config_required"}
	}
	raw, err := ReadPrivate(configPath)
	if err != nil {
		return &ManagedError{Code: "invalid_receiver_config"}
	}
	bridge, err := defaultBridgeFactory(raw)
	if err != nil {
		return &ManagedError{Code: "invalid_receiver_config_or_limits"}
	}
	r := Receiver{Bridge: bridge, BudgetPath: filepath.Join(state, "receiver-budget.json")}
	_, err = r.Budget()
	initialize := first && errors.Is(err, os.ErrNotExist)
	if err != nil && !initialize {
		return &ManagedError{Code: "budget_missing_invalid_or_changed"}
	}
	if testNumber != "" {
		testNumber, err = NormalizeNumber(testNumber)
		if err != nil {
			return err
		}
		if previous.TestNumber != "" && testNumber != previous.TestNumber {
			return &ManagedError{Code: "test_number_conflicts"}
		}
		tc, err := LoadPublishedTestContact()
		if err != nil {
			return err
		}
		book := handset.AddressBook{Path: filepath.Join(state, "handset.json.contacts.json")}
		if err := book.Save(handset.Contact{Name: tc.Name, Number: testNumber, CommunicationApproved: true}); err != nil {
			return err
		}
	} else {
		testNumber = previous.TestNumber
	}
	if initialize {
		if err := WritePrivate(r.BudgetPath, map[string]int{"limit": bridge.MaxRequests(), "used": 0}); err != nil {
			return err
		}
	}
	return WritePrivate(filepath.Join(state, receiverSettings), map[string]string{"receiver_config": configPath, "test_number": testNumber})
}

// ApprovedTestNumber resolves an explicit test-only grant. No flags grant no
// new approval. A custom number and the packaged contact are mutually exclusive.
func ApprovedTestNumber(published bool, custom string) (string, error) {
	if published {
		if custom != "" {
			return "", &ManagedError{Code: "select_one_test_number"}
		}
		tc, err := LoadPublishedTestContact()
		if err != nil || !tc.Available {
			return "", &ManagedError{Code: "test_contact_unavailable"}
		}
		return tc.Number, nil
	}
	if custom != "" {
		return NormalizeNumber(custom)
	}
	return "", nil
}

// verifyManagedIdentity prevents automatic enrollment of a second number if
// a previously paired receiver loses its handset file between reconnects.
func verifyManagedIdentity(state string) error {
	saved, err := ReadPrivate(filepath.Join(state, "managed-number.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	number, _ := saved["number"].(string)
	if err != nil || !numberRe.MatchString(number) {
		return &ManagedError{Code: "invalid_managed_number"}
	}
	profile, err := ReadPrivate(filepath.Join(state, "handset.json"))
	credential, _ := profile["credential"].(map[string]any)
	if err != nil || credential["number"] != number {
		return &ManagedError{Code: "managed_profile_missing_or_changed"}
	}
	return nil
}
