package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/logs"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/utils"
	"github.com/chainreactors/utils/encode"
	"github.com/chainreactors/utils/fileutils"
	"github.com/chainreactors/utils/parsers"

	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/utils/iutils"
)

func NewRunner() *Runner {
	return &Runner{
		Config: Config{},
	}
}

var ver = ""
var logFile = ".sock.lock"

type Runner struct {
	MiscOption    `group:"Miscellaneous Options"`
	InputOption   `group:"Input Options"`
	OutputOption  `group:"Output Options"`
	SmartOption   `group:"Smart Options"`
	AdvanceOption `group:"Advance Options"`
	ConfigOption  `group:"Configuration Options"`

	DisableSignalHook bool
	DisableLogFile    bool

	start    time.Time
	out      io.Writer
	logger   *logs.Logger
	ctx      context.Context
	embedded bool
	Config   Config
}

func (r *Runner) outputWriter() io.Writer {
	if r.out != nil {
		return r.out
	}
	return os.Stdout
}

func (r *Runner) getLogger() *logs.Logger {
	if r.logger != nil {
		return r.logger
	}
	return logs.Log
}

func (r *Runner) Prepare() (bool, error) {
	// 初始化日志工具
	if r.embedded {
		if r.logger == nil {
			r.logger = logs.NewLogger(logs.WarnLevel)
			r.logger.SetOutput(r.outputWriter())
		}
		if r.Quiet {
			r.logger.SetLevel(0)
			r.logger.SetQuiet(true)
		} else {
			if r.Debug {
				r.logger.SetLevel(logs.DebugLevel)
			}
			if !r.DisableLogFile {
				r.logger.SetFile(logFile)
				r.logger.Init()
			}
		}
	} else {
		if r.Quiet {
			logger := logs.NewLogger(0)
			logger.SetQuiet(true)
			logs.Log = logger
			r.logger = logger
		} else {
			logger := r.getLogger()
			if r.Debug {
				logger.SetLevel(logs.DebugLevel)
			}
			if !r.DisableLogFile {
				logger.SetFile(logFile)
				logger.Init()
			}
			r.logger = logger
		}
	}

	if r.embedded && r.NoGuess {
		return false, errors.New("--no-guess is not supported by embedded RunWithArgs: guessed-framework filtering is process-wide")
	}
	if r.embedded && r.Opsec {
		return false, errors.New("--opsec is not supported by embedded RunWithArgs: fingerprint opsec is process-wide")
	}
	if !r.embedded {
		ExecuterOptions.Options.Timeout = r.Delay + r.HttpsDelay
		HttpTimeout = time.Duration(r.Delay+r.HttpsDelay) * time.Second
		Opt.PluginDebug = r.PluginDebug
		parsers.NoGuess = r.NoGuess
		fileutils.Key = []byte(r.Key)
	}

	// 一些特殊的分支, 这些分支将会直接退出程序
	if r.Ver {
		fmt.Fprintln(r.outputWriter(), ver)
		return false, nil
	}

	r.PrepareConfig()

	if r.Exclude != "" {
		r.Config.Excludes = utils.ParseCIDRs(strings.Split(r.Exclude, ","))
	} else if r.ExcludeList != "" {
		ips, err := fileutils.LoadFileToSlice(r.ExcludeList)
		if err != nil {
			return false, err
		}
		r.Config.Excludes = utils.ParseCIDRs(ips)
	}

	if r.Config.Excludes != nil {
		r.Config.RunnerOpt.ExcludeCIDRs = r.Config.Excludes
	}
	if r.FormatterFilename != "" {
		if _, err := LoadNeutron(""); err != nil {
			return false, err
		}
		var formatOut string
		if r.Outputf != Default {
			formatOut = r.Outputf
		} else if r.FileOutputf != Default {
			formatOut = r.FileOutputf
		} else {
			// 根据文件后缀自动识别格式
			autoFormat := getFormatByFileExtension(r.Config.Filename)
			switch autoFormat {
			case "csv", "json", "jl":
				formatOut = autoFormat
			default:
				formatOut = "color"
			}
		}
		if err := formatOutputWithKey(r.outputWriter(), r.FormatterFilename, r.Config.Filename, formatOut, r.Config.Filenamef, r.Config.OutputDelimiter, r.Filters, r.FilterOr, r.Config.EffectiveKey()); err != nil {
			return false, err
		}
		return false, nil
	}
	// 输出 Config
	if r.Printer != "" {
		printConfigsTo(r.outputWriter(), r.Printer)
		return false, nil
	}

	if len(r.Proxy) != 0 {
		logger := r.getLogger()
		var proxies []*url.URL
		for _, u := range r.Proxy {
			uri, err := url.Parse(u)
			if err != nil {
				logger.Warnf("parse proxy error %s, skip proxy!", err.Error())
			} else {
				proxies = append(proxies, uri)
			}
		}
		if len(proxies) > 0 {
			dialContext, err := buildProxyDialer(proxies)
			if err != nil {
				logger.Warnf("parse proxy error %s, skip proxy!", err.Error())
			} else {
				// per-instance：socket/http 扫描经本 Runner 的 RunnerOption dialer。
				configureRunnerProxy(r.Config.Context(), r.Config.RunnerOpt, dialContext)
				if !r.embedded && ExecuterOptions != nil && ExecuterOptions.Options != nil {
					ExecuterOptions.Options.DialContext = dialContext
				}
			}
		}
	}
	return true, nil
}

func (r *Runner) Init() error {
	if err := LoadResources(); err != nil {
		return err
	}

	// CLI-specific overrides: reload from explicit file paths if provided.
	if r.PortConfig != "" {
		if err := LoadPortConfig(r.PortConfig); err != nil {
			return fmt.Errorf("load port config failed, %v", err)
		}
	}
	if len(r.FingerFile) > 0 {
		if err := LoadFinger(r.FingerFile); err != nil {
			return fmt.Errorf("load finger config failed, %v", err)
		}
	}
	for _, e := range r.Extract {
		if reg, ok := ExtractRegexps[e]; ok {
			Extractors[e] = reg
		} else {
			Extractors[e] = []*parsers.Extractor{
				{
					Name:            e,
					CompiledRegexps: []*regexp.Regexp{regexp.MustCompile(e)},
				},
			}
		}
	}

	if !r.embedded && r.AttackType != "" {
		ExecuterOptions.Options.AttackType = r.AttackType
	}
	if r.ExploitFile != "" && !r.embedded {
		if err := NeutronLoader(r.ExploitFile, r.Payloads); err != nil {
			return err
		}
	}

	if r.Opsec {
		fingers.OPSEC = true
		r.Config.RunnerOpt.Opsec = true
		ExecuterOptions.Options.Opsec = true
	}
	return nil
}

func (r *Runner) PrepareConfig() {
	ctx := r.ctx
	if ctx == nil {
		ctx = r.Config.Ctx
	}
	stats := NewScanStats()
	logger := r.getLogger()

	r.Config = Config{
		GOGOConfig: &parsers.GOGOConfig{
			IP:        r.IP,
			Ports:     r.Ports,
			ListFile:  r.ListFile,
			JsonFile:  r.JsonFile,
			Threads:   r.Threads,
			PortSpray: r.PortSpray,
			Mod:       r.Mod,
			NoScan:    r.NoScan,
		},
		RunnerOpt: &RunnerOption{
			Delay:        r.Delay,
			HttpsDelay:   r.HttpsDelay,
			VersionLevel: setVersionLevel(r.Verbose),
			Exploit:      setExploit(r.ExploitName, r.Exploit),
			Debug:        r.Debug,
			PluginDebug:  r.PluginDebug,
			Opsec:        r.Opsec,
			Ctx:          ctx,
			Logger:       logger,
			Stats:        stats,
			//SuffixStr:  r.SuffixStr,
		},
		IsListInput:       r.IsListInput,
		IsJsonInput:       r.IsJsonInput,
		PortProbe:         r.PortProbe,
		IpProbe:           r.IpProbe,
		NoSpray:           r.NoSpray,
		Filename:          r.Filename,
		FilePath:          r.FilePath,
		Compress:          !r.Compress,
		Tee:               r.Tee,
		Filters:           r.Filters,
		FilterOr:          r.FilterOr,
		OutputDelimiter:   r.OutputDelimiter,
		DisableSignalHook: r.DisableSignalHook,
		Embedded:          r.embedded,
		Key:               []byte(r.Key),
		Logger:            logger,
		Stats:             stats,
		Ctx:               ctx,
	}

	if r.FileOutputf == Default {
		// 根据文件后缀自动识别格式
		autoFormat := getFormatByFileExtension(r.Filename)
		if autoFormat == "dat" {
			r.Config.FileOutputf = "jl" // dat格式默认使用jsonlines
		} else {
			r.Config.Compress = false
			r.Config.FileOutputf = autoFormat
		}
	} else {
		r.Config.FileOutputf = r.FileOutputf
		if !r.AutoFile && !r.HiddenFile && isPlaintextFileExtension(r.Filename) {
			r.Config.Compress = false
		}
	}

	if r.Outputf == Default {
		r.Config.Outputf = "full"
	} else {
		r.Config.Outputf = r.Outputf
	}

	for _, filterStr := range r.OutputFilters {
		k, v, op := parseFilterString(filterStr)
		if op != "" {
			r.Config.OutputFilters = append(r.Config.OutputFilters, []string{k, v, op})
		}
	}

	for _, filterStr := range r.ScanFilters {
		k, v, op := parseFilterString(filterStr)
		if op != "" {
			r.Config.RunnerOpt.ScanFilters = append(r.Config.RunnerOpt.ScanFilters, []string{k, v, op})
		}
	}

	if r.AutoFile {
		r.Config.Filenamef = "auto"
	} else if r.HiddenFile {
		r.Config.Filenamef = "hidden"
	}

	if r.Ping {
		r.Config.AliveSprayMod = append(r.Config.AliveSprayMod, "icmp")
	}
}

func (r *Runner) Run() error {
	r.start = time.Now()
	if r.embedded {
		runTemplates, err := r.newRunTemplates()
		if err != nil {
			return err
		}
		r.Config.RunnerOpt.Templates = runTemplates
	}
	if r.WorkFlowName == "" && !r.IsWorkFlow {
		return r.runWithCMD()
	} else {
		var workflowMap = WorkflowMap{}
		if r.IsWorkFlow {
			content, err := LoadFile(os.Stdin)
			if err != nil {
				return err
			}
			workflows, err := ParseWorkflowsFromInput(content)
			if err != nil {
				return err
			}
			workflowMap["tmp"] = workflows
			r.WorkFlowName = "tmp"
		} else if fileutils.IsExist(r.WorkFlowName) {
			file, err := fileutils.Open(r.WorkFlowName)
			if err != nil {
				return err
			}
			content, err := LoadFile(file)
			if err != nil {
				return err
			}
			workflows, err := ParseWorkflowsFromInput(content)
			if err != nil {
				return err
			}
			workflowMap["tmp"] = workflows
			r.WorkFlowName = "tmp"
		} else {
			if bs, ok := encode.DSLParser(r.WorkFlowName); ok {
				workflows, err := ParseWorkflowsFromInput(bs)
				if err != nil {
					return err
				}
				workflowMap["tmp"] = workflows
			} else {
				var err error
				workflowMap, err = LoadWorkFlow()
				if err != nil {
					return err
				}
			}
		}
		return r.runWithWorkFlow(workflowMap)
	}
}

func (r *Runner) newRunTemplates() (*RunTemplates, error) {
	options := &protocols.ExecuterOptions{
		Options: &protocols.Options{
			Timeout:     r.Delay + r.HttpsDelay,
			AttackType:  r.AttackType,
			DialContext: r.Config.RunnerOpt.ProxyDialContext,
		},
	}
	if r.ExploitFile != "" {
		options.Options.VarsPayload = ParserCmdPayload(r.Payloads)
		return LoadRunTemplates(r.ExploitFile, options)
	}
	return NewRunTemplates(TemplateMap, ChainExec, options), nil
}

func (r *Runner) runWithCMD() error {
	config := r.Config
	if config.Ctx != nil && config.RunnerOpt != nil && config.RunnerOpt.Ctx == nil {
		config.RunnerOpt.Ctx = config.Ctx
	}
	logger := config.GetLogger()

	if config.Filename != "" {
		logger.Warn("The result file has been specified, other files will not be created.")
	}

	if config.Filename == "" && config.IsBSmart() {
		config.SmartBFilename = GetFilename(&config, "bcidr")
	}
	if config.Filename == "" && config.IsSmart() {
		config.SmartCFilename = GetFilename(&config, "ccidr")
	}
	if config.Filename == "" && config.HasAlivedScan() {
		config.AlivedFilename = GetFilename(&config, "alived")
	}

	if config.Filenamef != "" {
		config.Filename = GetFilename(&config, config.FileOutputf)
	}

	preparedConfig, err := InitConfig(&config)
	if err != nil {
		return err
	}
	defer r.Close(&config)
	RunTask(*preparedConfig) // 运行
	return nil
}

func (r *Runner) runWithWorkFlow(workflowMap WorkflowMap) error {
	logger := r.getLogger()
	if workflows := workflowMap.Choice(r.WorkFlowName); len(workflows) > 0 {
		for _, workflow := range workflows {
			if r.Config.Context().Err() != nil {
				break
			}
			logger.Important("workflow " + workflow.Name + " starting")
			config := workflow.PrepareConfig(r.Config)
			config.Ctx = r.Config.Ctx
			stepStats := NewScanStats()
			config.Stats = stepStats
			if r.Config.RunnerOpt != nil {
				optCopy := *r.Config.RunnerOpt
				optCopy.Ctx = r.Config.Ctx
				optCopy.Stats = stepStats
				if r.Verbose != nil {
					optCopy.VersionLevel = setVersionLevel(r.Verbose)
				} else {
					optCopy.VersionLevel = workflow.Verbose
				}
				if r.Config.RunnerOpt.Exploit != "none" {
					optCopy.Exploit = setExploit(r.ExploitName, r.Exploit)
				} else {
					optCopy.Exploit = workflow.Exploit
				}
				config.RunnerOpt = &optCopy
			}

			if config.Mod == SUPERSMARTB {
				config.FileOutputf = SUPERSMARTB
			}

			if config.Filename != "" {
				logger.Warn("The result file has been specified, other files will not be created.")
			}

			if config.Filename == "" && config.IsBSmart() {
				config.SmartBFilename = GetFilename(config, "bcidr")
			}
			if config.Filename == "" && config.IsSmart() {
				config.SmartCFilename = GetFilename(config, "ccidr")
			}
			if config.Filename == "" && config.HasAlivedScan() {
				config.AlivedFilename = GetFilename(config, "alived")
			}
			if config.Filenamef != "" {
				config.Filename = GetFilename(config, config.FileOutputf)
			}

			preparedConfig, err := InitConfig(config)
			if err != nil {
				return err
			}
			func() {
				defer r.Close(config)
				RunTask(*preparedConfig)
			}()
		}
	} else {
		return fmt.Errorf("not found workflow %s", r.WorkFlowName)
	}
	return nil
}

func (r *Runner) Close(config *Config) {
	config.Close() // 关闭result与extract写入管道

	if r.HiddenFile {
		iutils.Chtime(config.Filename)
		if config.SmartBFile != nil && config.SmartBFile.IsInitialized() {
			iutils.Chtime(config.SmartBFilename)
		}
		if config.SmartCFile != nil && config.SmartCFile.IsInitialized() {
			iutils.Chtime(config.SmartBFilename)
		}
	}

	logger := config.GetLogger()
	// 任务统计
	aliveSum := loadAliveSum(config)
	runSum := loadRunSum(config)
	logger.Importantf("Alived: %d, Total: %d", aliveSum, runSum)

	if stats := config.EffectiveStats(); stats != nil && config.RunnerOpt.HasProxy() {
		if proxyErrs := stats.LoadProxyErr(); proxyErrs > 0 {
			logger.Warnf("Proxy dial failures: %d/%d probes could not reach or authenticate to the proxy (sample: %s); check proxy address, credentials and TLS settings", proxyErrs, runSum, stats.ProxySampleError())
		}
		if limited := stats.LoadProxyRateLimit(); limited > 0 {
			logger.Warnf("Proxy rate limited: %d/%d probes were refused with 429 Too Many Requests (sample: %s); lower -t threads or raise the proxy quota", limited, runSum, stats.RateLimitSampleError())
		}
	}

	logger.Important("Time consuming: " + time.Since(r.start).String())

	// 输出文件名
	if config.File != nil && config.File.IsInitialized() {
		logger.Important("Results: " + config.Filename)
	}
	if config.SmartBFile != nil && config.SmartBFile.IsInitialized() {
		logger.Important("B CIDRs result: " + config.SmartBFilename)
	}
	if config.SmartCFile != nil && config.SmartCFile.IsInitialized() {
		logger.Important("c CIDRs result: " + config.SmartCFilename)
	}
	if config.AliveFile != nil && config.AliveFile.IsInitialized() {
		logger.Important("Alived result: " + config.AlivedFilename)
	}
	if fileutils.IsExist(config.Filename + "_extract") {
		logger.Important("extractor result: " + config.Filename + "_extract")
	}
}

func printConfigs(t string) {
	printConfigsTo(os.Stdout, t)
}

func printConfigsTo(w io.Writer, t string) {
	if w == nil {
		w = os.Stdout
	}
	if t == "port" {
		PrintportconfigTo(w)
	} else if t == "neutron" || t == "nuclei" {
		PrintNeutronPocTo(w)
	} else if t == "workflow" {
		PrintWorkflowTo(w)
	} else if t == "extract" {
		PrintExtractTo(w)
	} else {
		fmt.Fprintln(w, "choice port|workflow|neutron|extract")
	}
}

func NeutronLoader(pocfile string, payloads []string) error {
	ExecuterOptions.Options.VarsPayload = ParserCmdPayload(payloads)
	var err error
	TemplateMap, err = LoadNeutron(pocfile)
	if err != nil {
		return err
	}
	return nil
}

func parseFilterString(s string) (k, v, op string) {
	if strings.Contains(s, "::") {
		kv := strings.Split(s, "::")
		return kv[0], kv[1], "::"
	} else if strings.Contains(s, "==") {
		kv := strings.Split(s, "==")
		return kv[0], kv[1], "=="
	} else if strings.Contains(s, "!=") {
		kv := strings.Split(s, "!=")
		return kv[0], kv[1], "!="
	} else if strings.Contains(s, "!:") {
		kv := strings.Split(s, "!:")
		return kv[0], kv[1], "!:"
	}
	return "", "", ""
}

func setVersionLevel(v []bool) int {
	if len(v) == 1 {
		return 1
	} else if len(v) == 2 {
		return 2
	}
	return 0
}

func setExploit(name string, enable bool) string {
	if name != "" {
		return name
	} else if enable {
		return "auto"
	}
	return "none"
}

// getFormatByFileExtension 根据文件扩展名自动识别输出格式
// 支持的格式: txt, csv, json, dat(默认)
func getFormatByFileExtension(filename string) string {
	if filename == "" {
		return "dat" // 默认格式
	}

	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".txt":
		return "full"
	case ".csv":
		return "csv"
	case ".json", ".jsonl", ".ndjson":
		return "jl"
	case ".dat":
		return "dat"
	default:
		return "dat" // 默认格式
	}
}

func isPlaintextFileExtension(filename string) bool {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".json", ".jsonl", ".ndjson", ".txt", ".csv":
		return true
	default:
		return false
	}
}
