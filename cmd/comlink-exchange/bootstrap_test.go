package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/comlink/internal/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
)

// Issuance exchanges public keys and a signed credential. The endpoint's
// private key and the issuer's private key remain in separate directories.
func TestEndpointLocalIdentityBinding(t *testing.T) {
	endpointDir, issuerDir := t.TempDir(), t.TempDir()
	identityFile := filepath.Join(endpointDir, "identity.json")
	publicFile := filepath.Join(issuerDir, "owner.json")
	motherFile := filepath.Join(issuerDir, "mother.json")
	credentialFile := filepath.Join(endpointDir, "credential.json")
	rootsFile := filepath.Join(endpointDir, "roots.json")
	profile := filepath.Join(endpointDir, "handset.json")
	root, _ := circuit.NewIdentity()
	rootPublic, _ := root.Public()
	if err := privateWrite(motherFile, root); err != nil {
		t.Fatal(err)
	}
	write := func(path string, value any) {
		t.Helper()
		raw, _ := json.Marshal(value)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(args ...string) ([]byte, error) {
		t.Helper()
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout := os.Stdout
		os.Stdout = write
		err = run(args)
		os.Stdout = stdout
		write.Close()
		raw, _ := io.ReadAll(read)
		read.Close()
		return raw, err
	}
	raw, err := invoke("keygen", "--file", identityFile)
	if err != nil {
		t.Fatal(err)
	}
	var owner circuit.Public
	if json.Unmarshal(raw, &owner) != nil || owner.Validate() != nil {
		t.Fatal("keygen did not emit a public identity")
	}
	var endpointKey circuit.Identity
	if err = privateRead(identityFile, &endpointKey); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), base64.StdEncoding.EncodeToString(endpointKey.Signing)) {
		t.Fatal("keygen emitted private key")
	}
	write(publicFile, owner)
	number := "pilot001" + strings.Repeat("n", 120)
	raw, err = invoke("mint", "--mother", motherFile, "--owner-public", publicFile, "--number", number)
	if err != nil {
		t.Fatal(err)
	}
	var credential circuit.Credential
	if json.Unmarshal(raw, &credential) != nil || credential.Verify() != nil {
		t.Fatal("invalid public credential")
	}
	write(credentialFile, credential)
	write(rootsFile, map[string]string{"pilot001": base64.StdEncoding.EncodeToString(rootPublic.Signing)})
	args := []string{"bind", "--identity", identityFile, "--credential", credentialFile, "--roots", rootsFile, "--file", profile}
	if _, err = invoke(args...); err != nil {
		t.Fatal(err)
	}
	var cfg handset.Config
	if err = privateRead(profile, &cfg); err != nil || cfg.Credential.Number != number {
		t.Fatal("profile binding failed", err)
	}
	if _, err = invoke(args...); err == nil {
		t.Fatal("bind overwrote an existing endpoint profile")
	}
	other, _ := circuit.NewIdentity()
	otherPublic, _ := other.Public()
	wrong, _ := circuit.Mint(root, number, otherPublic)
	write(credentialFile, wrong)
	args[len(args)-1] = filepath.Join(endpointDir, "wrong-profile.json")
	if _, err = invoke(args...); err == nil {
		t.Fatal("accepted credential for another endpoint key")
	}
	if _, err = os.Stat(args[len(args)-1]); !os.IsNotExist(err) {
		t.Fatal("failed binding wrote a profile")
	}
}
