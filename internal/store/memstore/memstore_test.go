package memstore_test

import (
	"testing"

	"github.com/Prasad-maker/spiffebroker/internal/store"
	"github.com/Prasad-maker/spiffebroker/internal/store/memstore"
	"github.com/Prasad-maker/spiffebroker/internal/store/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return memstore.New(nil) })
}
