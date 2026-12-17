//go:build !tinygo
// +build !tinygo

package pkg

import (
	"fmt"
	"github.com/chainreactors/utils/parsers"
	"github.com/chainreactors/utils/fileutils"
	"gopkg.in/yaml.v3"
	"strings"
	"sync"

	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/neutron/templates"
)

var loadTemplatesMu sync.Mutex

var ExecuterOptions *protocols.ExecuterOptions = &protocols.ExecuterOptions{
	Options: &protocols.Options{
		Timeout: 5,
	},
}

func ParserCmdPayload(payloads []string) map[string]interface{} {
	var vars = make(map[string]interface{})
	for _, payload := range payloads {
		if i := strings.Index(payload, "="); i != -1 {
			//content := files.LoadCommonArg(payload[i+1:])
			var content []byte
			if f, err := fileutils.Open(payload[i+1:]); err != nil {
				content = []byte(payload[i+1:])
			} else {
				content = fileutils.DecryptFile(f, nil)
			}
			vars[payload[:i]] = CleanSpiltCFLR(string(content))
		} else {
			fmt.Println("[warn] incorrect format, skip " + payload)
		}
	}

	return vars
}

var (
	TemplateMap map[string][]*templates.Template
	ChainExec   *templates.ChainExecutor
)

func LoadNeutron(filename string) (map[string][]*templates.Template, error) {
	if filename == "" {
		return LoadTemplates(LoadConfig("neutron"))
	} else {
		content, err := readNeutronSource(filename)
		if err != nil {
			return nil, err
		}
		return LoadTemplates(content)
	}
}

func LoadTemplates(content []byte) (map[string][]*templates.Template, error) {
	if len(content) == 0 {
		return make(map[string][]*templates.Template), nil
	}
	loadTemplatesMu.Lock()
	defer loadTemplatesMu.Unlock()

	var t []*templates.Template

	var templatemap = make(map[string][]*templates.Template)
	chainExec := templates.NewChainExecutor(templates.ChainConfig{})
	err := yaml.Unmarshal(content, &t)
	if err != nil {
		return nil, fmt.Errorf("neutron config load FAIL!, %s", err.Error())
	}
	for _, template := range t {
		err = template.Compile(ExecuterOptions)
		if err != nil {
			continue
		}

		indexTemplate(templatemap, chainExec, template)

		// add zombie-finger map
		if template.Info.Zombie != "" {
			for _, tag := range template.GetTags() {
				parsers.ZombieMap[strings.ToLower(tag)] = template.Info.Zombie
			}
			for _, finger := range template.Fingers {
				parsers.ZombieMap[finger] = template.Info.Zombie
			}
		}
	}
	ChainExec = chainExec
	parsers.RegisterZombieServiceAlias()
	return templatemap, nil
}
