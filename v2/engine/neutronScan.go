//go:build !tinygo
// +build !tinygo

package engine

import (
	"fmt"
	"strings"

	"github.com/chainreactors/fingers/common"
	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/neutron/templates"
	"github.com/chainreactors/utils/parsers"
)

func NeutronScan(opt *RunnerOption, target string, result *Result) {
	if opt.Exploit != "none" {
		if opt.Exploit != "auto" {
			executeTemplates(opt, result, strings.Split(opt.Exploit, ","), target)
		} else {
			pocs := result.Frameworks.GetNames()
			if result.IsHttp {
				pocs = append(pocs, "http")
			}
			executeTemplates(opt, result, pocs, target)
		}
	}
}

func executeTemplates(opt *RunnerOption, result *Result, pocs []string, target string) {
	var vulns []*common.Vuln

	templateMap, chainExec := TemplateMap, ChainExec
	if opt.Templates != nil {
		templateMap, chainExec = opt.Templates.Map, opt.Templates.Chain
	}
	index := make(map[string]*templates.Template)
	startIDs := choiceTemplateIDs(templateMap, pocs, index)

	chainExec.Execute(startIDs, func(id string, vars map[string]interface{}) *templates.ChainResult {
		tmpl, ok := index[id]
		if !ok {
			return nil
		}
		if opt.Templates != nil {
			compiled, err := opt.Templates.Compile(tmpl)
			if err != nil {
				opt.GetLogger().Debugf("neutron compile %s error: %v", id, err)
				return nil
			}
			tmpl = compiled
		}
		opt.GetLogger().Debugf("neutron scan %s with %s", target, id)
		res, err := tmpl.Execute(target, nil)
		if err != nil || res == nil {
			opt.GetLogger().Debugf("neutron scan %s with %s error: %v", target, id, err)
			return nil
		}
		for name, extract := range res.ExtractsByName() {
			result.AddExtract(&parsers.Extracted{Name: name, ExtractResult: extract})
		}
		detail := make(map[string][]string, len(res.DynamicValues))
		for k, v := range res.DynamicValues {
			switch val := v.(type) {
			case []string:
				detail[k] = val
			case string:
				detail[k] = []string{val}
			default:
				detail[k] = []string{fmt.Sprint(v)}
			}
		}
		vulns = append(vulns, &common.Vuln{
			Name:          tmpl.Id,
			Payload:       res.PayloadValues,
			Detail:        detail,
			SeverityLevel: common.GetSeverityLevel(tmpl.Info.Severity),
			Tags:          strings.Split(tmpl.Info.Tags, ","),
		})
		return &templates.ChainResult{}
	})

	result.AddVulns(vulns)
}

// choiceTemplateIDs selects templates by name/tag/finger, populates index, and returns unique IDs.
func choiceTemplateIDs(templateMap map[string][]*templates.Template, titles []string, index map[string]*templates.Template) []string {
	if len(titles) == 0 {
		return nil
	}
	var sources [][]*templates.Template
	if titles[0] == "all" {
		for _, tmpls := range templateMap {
			sources = append(sources, tmpls)
		}
	} else {
		for _, t := range titles {
			if tmpls, ok := templateMap[strings.ToLower(t)]; ok {
				sources = append(sources, tmpls)
			}
		}
	}
	var ids []string
	for _, tmpls := range sources {
		for _, tmpl := range tmpls {
			if _, dup := index[tmpl.Id]; dup {
				continue
			}
			index[tmpl.Id] = tmpl
			ids = append(ids, tmpl.Id)
		}
	}
	return ids
}
