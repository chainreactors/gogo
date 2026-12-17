package pkg

import (
	"sync"

	"github.com/chainreactors/utils"
)

type ResourceProvider func(string) []byte

var resourceProvider struct {
	sync.RWMutex
	fn ResourceProvider
}

var defaultResources struct {
	sync.Mutex
	loaded bool
}

func SetResourceProvider(provider ResourceProvider) {
	resourceProvider.Lock()
	resourceProvider.fn = provider
	resourceProvider.Unlock()

	defaultResources.Lock()
	defaultResources.loaded = false
	defaultResources.Unlock()
}

func ResetResourceProvider() {
	SetResourceProvider(nil)
}

var resourceLoader struct {
	sync.RWMutex
	fn func() error
}

func SetResourceLoader(fn func() error) {
	resourceLoader.Lock()
	defer resourceLoader.Unlock()
	resourceLoader.fn = fn
}

func LoadResources() error {
	resourceLoader.RLock()
	fn := resourceLoader.fn
	resourceLoader.RUnlock()
	if fn != nil {
		return fn()
	}
	return defaultLoadResources()
}

func defaultLoadResources() error {
	defaultResources.Lock()
	defer defaultResources.Unlock()
	if defaultResources.loaded && utils.PrePort != nil && FingerEngine != nil {
		return nil
	}
	if err := LoadPortConfig(""); err != nil {
		return err
	}
	if err := LoadFinger(nil); err != nil {
		return err
	}
	if err := LoadExtractor(); err != nil {
		return err
	}
	defaultResources.loaded = true
	return nil
}

// LoadEmbeddedConfig loads the standalone embedded config without consulting
// an installed external provider.
func LoadEmbeddedConfig(typ string) []byte {
	return loadEmbeddedConfig(typ)
}

// LoadConfig loads config bytes from the external provider first, then from
// the embedded templates kept for standalone gogo compatibility.
func LoadConfig(typ string) []byte {
	resourceProvider.RLock()
	provider := resourceProvider.fn
	resourceProvider.RUnlock()
	if provider != nil {
		if data := provider(typ); len(data) > 0 {
			return data
		}
	}
	return loadEmbeddedConfig(typ)
}
