package host

import (
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// EntryVaults protects existing canonical stores. None of the wrappers
// acquires a key while opening a domain or allocates a second registry.
type EntryVaults struct {
	Flows    identity.FlowVault
	Registry devices.RegistryVault
	Journal  control.PINJournal
	Restart  ManagedCipher
}

func (a RowAuthority) EntryVaults() (EntryVaults, error) {
	var zero EntryVaults
	flow, err := a.Cipher("flow")
	if err != nil {
		return zero, err
	}
	registry, err := a.Cipher("registry")
	if err != nil {
		return zero, err
	}
	pin, err := a.Cipher("pin")
	if err != nil {
		return zero, err
	}
	restart, err := a.Cipher("restart")
	if err != nil {
		return zero, err
	}
	return EntryVaults{
		Flows:    identity.FlowVault{Environment: "staging", Seal: flow.Seal, Open: flow.Open},
		Registry: devices.RegistryVault{Environment: "staging", Seal: registry.Seal, Open: registry.Open},
		Journal:  control.PINJournal{Environment: "staging", Seal: pin.Seal}, Restart: restart,
	}, nil
}
