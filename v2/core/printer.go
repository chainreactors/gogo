package core

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/utils"
)

func Printportconfig() {
	PrintportconfigTo(os.Stdout)
}

func PrintportconfigTo(w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	preset, err := LoadPortPreset()
	if err != nil {
		fmt.Fprintln(w, "Error loading port config: "+err.Error())
		return
	}
	if len(preset.NameMap) == 0 && len(preset.TagMap) == 0 && utils.PrePort != nil {
		preset = utils.PrePort
	}
	fmt.Fprintln(w, "当前已有端口配置: (根据端口类型分类)")
	for k, v := range preset.NameMap {
		fmt.Fprintln(w, "\t", k, ": ", strings.Join(v, ","))
	}
	fmt.Fprintln(w, "当前已有端口配置: (根据服务分类)")
	for k, v := range preset.TagMap {
		fmt.Fprintln(w, "\t", k, ": ", strings.Join(v, ","))
	}
}

func PrintNeutronPoc() {
	PrintNeutronPocTo(os.Stdout)
}

func PrintNeutronPocTo(w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	templateMap, err := LoadNeutron("")
	if err != nil {
		fmt.Fprintln(w, "Error loading neutron: "+err.Error())
		return
	}
	if len(templateMap) == 0 && len(TemplateMap) > 0 {
		templateMap = TemplateMap
	}
	fmt.Fprintln(w, "Neutron Pocs")
	for k, v := range templateMap {
		fmt.Fprintln(w, k+":")
		for _, t := range v {
			var payload string
			for _, request := range t.RequestsHTTP {
				for name := range request.Payloads {
					payload += name + "\t"
				}
			}
			for _, request := range t.RequestsNetwork {
				for name := range request.Payloads {
					payload += name + "\t"
				}
			}
			if payload != "" {
				payload = "payloads: " + payload
			}
			fmt.Fprintf(w, "\t%s\t%s\t%s\t%s %s\n", t.Id, t.Info.Name, t.Info.Severity, t.Info.Description, payload)
		}
	}
}

func Pad(s string, length int) string {
	if len(s) < length {
		for i := 0; i < length-len(s); i++ {
			s += " "
		}
	}
	return s
}

func PrintWorkflow() {
	PrintWorkflowTo(os.Stdout)
}

func PrintWorkflowTo(w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	table := new(tabwriter.Writer)
	table.Init(w, 4, 8, 0, '\t', tabwriter.AlignRight)

	fmt.Fprint(table, "index\tip          \tport     \tmod\tping\tport-probe\tip-probe\tversion\texploit\toutputFile\toutputPath\n")
	wfMap, err := LoadWorkFlow()
	if err != nil {
		fmt.Fprintln(w, "Error loading workflows: "+err.Error())
		return
	}
	for name, workflows := range wfMap {
		fmt.Fprint(table, name+": \n")
		for i, wf := range workflows {
			if wf.IP == "" {
				wf.IP = "(to be input)"
			}
			fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%t\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", i, wf.IP, Pad(wf.Ports, 15), wf.Mod, wf.Ping, Pad(wf.PortProbe, 12), Pad(wf.IpProbe, 12), wf.Verbose, wf.Exploit, wf.File, wf.Path, wf.Description)
		}
	}
	table.Flush()
}

func PrintExtract() {
	PrintExtractTo(os.Stdout)
}

func PrintExtractTo(w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	extractRegexps, err := LoadExtractorMap()
	if err != nil {
		fmt.Fprintln(w, "Error loading extractors: "+err.Error())
		return
	}
	if len(extractRegexps) == 0 && len(ExtractRegexps) > 0 {
		extractRegexps = ExtractRegexps
	}
	fmt.Fprintln(w, "name\tregexp")
	for name, extract := range extractRegexps {
		fmt.Fprintln(w, name+":")
		for i, e := range extract {
			fmt.Fprintf(w, "\t%d: %s\n", i, e.Name)
		}
	}
}
