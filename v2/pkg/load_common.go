//go:build !tinygo
// +build !tinygo

package pkg

import (
	"fmt"
	"gopkg.in/yaml.v3"
	"strings"

	"github.com/chainreactors/fingers/fingerprinthub"
	"github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/utils"
	"github.com/chainreactors/utils/parsers"
)

var (
	FingerEngine         *fingers.FingersEngine
	FingerprintHubEngine *fingerprinthub.FingerPrintHubEngine
	Extractor            []*parsers.Extractor
	Extractors           = make(parsers.Extractors)
	ExtractRegexps       = map[string][]*parsers.Extractor{}
)

// LoadFinger 加载指纹到全局变量
func LoadFinger(fileutils []string) error {
	var err error

	httpfs, err := fingers.LoadFingers(LoadConfig("http"))
	if err != nil {
		return err
	}

	socketfs, err := fingers.LoadFingers(LoadConfig("socket"))
	if err != nil {
		return err
	}

	FingerEngine, err = fingers.NewEngineWithPreset(httpfs, socketfs, utils.PrePort)
	if err != nil {
		return err
	}

	FingerprintHubEngine, err = fingerprinthub.NewFingerPrintHubEngine(
		LoadConfig("fingerprinthub_web"),
		[]byte("[]"),
	)
	if err != nil {
		return err
	}

	for _, file := range fileutils {
		content, err := LoadResource(file)
		if err != nil {
			return err
		}
		var fs fingers.Fingers
		err = yaml.Unmarshal(content, &fs)
		if err != nil {
			return err
		}
		err = FingerEngine.Append(fs)
		if err != nil {
			return err
		}
	}

	return nil
}

func LoadPortPreset() (*utils.PortPreset, error) {
	var ports []*utils.PortConfig
	if err := yaml.Unmarshal(LoadConfig("port"), &ports); err != nil {
		return nil, err
	}
	return utils.NewPortPreset(ports), nil
}

func LoadPortConfig(portConfig string) error {
	var ports []*utils.PortConfig
	var err error
	if portConfig == "" {
		err = yaml.Unmarshal(LoadConfig("port"), &ports)
		if err != nil {
			return err
		}
	} else {
		content, err := LoadResource(portConfig)
		if err != nil {
			return err
		}
		err = yaml.Unmarshal(content, &ports)
		if err != nil {
			return err
		}
	}

	utils.PrePort = utils.NewPortPreset(ports)
	return nil
}

func LoadExtractorMap() (map[string][]*parsers.Extractor, error) {
	var extracted []*parsers.Extractor
	if err := yaml.Unmarshal(LoadConfig("extract"), &extracted); err != nil {
		return nil, err
	}
	res := make(map[string][]*parsers.Extractor)
	for _, extract := range extracted {
		res[extract.Name] = []*parsers.Extractor{extract}
		for _, tag := range extract.Tags {
			res[tag] = append(res[tag], extract)
		}
	}
	return res, nil
}

func LoadExtractor() error {
	Extractors = make(parsers.Extractors)
	ExtractRegexps = make(map[string][]*parsers.Extractor)
	err := yaml.Unmarshal(LoadConfig("extract"), &Extractor)
	if err != nil {
		return err
	}

	for _, extract := range Extractor {
		extract.Compile()

		ExtractRegexps[extract.Name] = []*parsers.Extractor{extract}
		for _, tag := range extract.Tags {
			if _, ok := ExtractRegexps[tag]; !ok {
				ExtractRegexps[tag] = []*parsers.Extractor{extract}
			} else {
				ExtractRegexps[tag] = append(ExtractRegexps[tag], extract)
			}
		}
	}
	return nil
}

func LoadWorkFlow() (WorkflowMap, error) {
	var workflows []*Workflow
	var err error
	err = yaml.Unmarshal(LoadConfig("workflow"), &workflows)
	if err != nil {
		return nil, fmt.Errorf("workflow load FAIL, %s", err.Error())
	}

	// 设置默认参数
	for _, w := range workflows {
		// 参数默认值
		if w.IpProbe == "" {
			w.IpProbe = Default
		}
		if w.PortProbe == "" {
			w.PortProbe = Default
		}
		if w.Ports == "" {
			w.Ports = "top1"
		}
		if w.Mod == "" {
			w.Mod = Default
		}
		if w.File == "" {
			w.File = "auto"
		}
		//if w.Path == "" {
		//	w.Path = "."
		//}
		if w.Exploit == "" {
			w.Exploit = "none"
		}
	}

	var tmpmap = make(map[string][]*Workflow)
	for _, workflow := range workflows {
		tmpmap[strings.ToLower(workflow.Name)] = append(tmpmap[strings.ToLower(workflow.Name)], workflow)
		for _, tag := range workflow.Tags {
			tmpmap[strings.ToLower(tag)] = append(tmpmap[strings.ToLower(tag)], workflow)
		}
	}
	return tmpmap, nil
}

type WorkflowMap map[string][]*Workflow

func (m WorkflowMap) Choice(name string) []*Workflow {
	var workflows []*Workflow
	name = strings.TrimSpace(name)
	names := strings.Split(name, ",")
	for _, n := range names {
		workflows = append(workflows, m[strings.ToLower(n)]...)
	}
	return workflows
}
