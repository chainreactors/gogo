package pkg

import (
	"fmt"
	"io/ioutil"
	"strings"
	"sync"

	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/neutron/templates"
	"github.com/chainreactors/utils/encode"
	"github.com/chainreactors/utils/fileutils"
	"gopkg.in/yaml.v3"
)

type RunTemplates struct {
	Map   map[string][]*templates.Template
	Chain *templates.ChainExecutor

	options  *protocols.ExecuterOptions
	mu       sync.Mutex
	compiled map[*templates.Template]compiledTemplate
}

type compiledTemplate struct {
	template *templates.Template
	err      error
}

func NewRunTemplates(templateMap map[string][]*templates.Template, chain *templates.ChainExecutor, options *protocols.ExecuterOptions) *RunTemplates {
	return &RunTemplates{
		Map:      templateMap,
		Chain:    chain,
		options:  options,
		compiled: make(map[*templates.Template]compiledTemplate),
	}
}

func LoadRunTemplates(filename string, options *protocols.ExecuterOptions) (*RunTemplates, error) {
	content, err := readNeutronSource(filename)
	if err != nil {
		return nil, err
	}
	var loaded []*templates.Template
	if err := yaml.Unmarshal(content, &loaded); err != nil {
		return nil, fmt.Errorf("neutron config load FAIL!, %s", err.Error())
	}
	templateMap := make(map[string][]*templates.Template)
	chainExec := templates.NewChainExecutor(templates.ChainConfig{})
	for _, template := range loaded {
		indexTemplate(templateMap, chainExec, template)
	}
	return NewRunTemplates(templateMap, chainExec, options), nil
}

func (r *RunTemplates) Compile(source *templates.Template) (*templates.Template, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if done, ok := r.compiled[source]; ok {
		return done.template, done.err
	}
	template, err := compileTemplateCopy(source, r.options)
	r.compiled[source] = compiledTemplate{template: template, err: err}
	return template, err
}

func compileTemplateCopy(source *templates.Template, options *protocols.ExecuterOptions) (*templates.Template, error) {
	content, err := yaml.Marshal(source)
	if err != nil {
		return nil, err
	}
	var template templates.Template
	if err := yaml.Unmarshal(content, &template); err != nil {
		return nil, err
	}
	if err := template.Compile(options); err != nil {
		return nil, err
	}
	return &template, nil
}

func indexTemplate(templateMap map[string][]*templates.Template, chainExec *templates.ChainExecutor, template *templates.Template) {
	for _, finger := range template.Fingers {
		templateMap[strings.ToLower(finger)] = append(templateMap[strings.ToLower(finger)], template)
	}

	if template.Id != "" {
		templateMap[strings.ToLower(template.Id)] = append(templateMap[strings.ToLower(template.Id)], template)
		chainExec.Add(template.Id, template.Chains)
	}

	// 以tag归类
	for _, tag := range template.GetTags() {
		tag := strings.ToLower(tag)
		templateMap[tag] = append(templateMap[tag], template)
	}
}

func readNeutronSource(filename string) ([]byte, error) {
	if fileutils.IsExist(filename) {
		return ioutil.ReadFile(filename)
	}
	return encode.Base64Decode(filename), nil
}
