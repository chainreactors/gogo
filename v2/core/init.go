package core

import (
	"bytes"
	"fmt"
	"io/ioutil"
	"os"
	"strings"

	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/utils"
	"github.com/chainreactors/utils/fileutils"
	"github.com/chainreactors/utils/iutils"
	"github.com/chainreactors/utils/parsers"
)

func LoadFile(file *os.File) ([]byte, error) {
	defer file.Close()
	content, err := ioutil.ReadAll(file)
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(content), nil
}

func InitConfig(config *Config) (*Config, error) {
	logger := config.GetLogger()
	err := config.Validate()
	if err != nil {
		return nil, err
	}

	if config.Threads == 0 {
		config.Threads = LinuxDefaultThreads
		if Win || Mac {
			config.Threads = WindowsMacDefaultThreads
		} else if iutils.IsLinux() {
			if fdlimit := iutils.GetFdLimit(); config.Threads > fdlimit {
				logger.Warnf("System fd limit: %d , Please exec 'ulimit -n 65535'", fdlimit)
				logger.Warnf("Now set threads to %d", fdlimit-100)
				config.Threads = fdlimit - 100
			}
		}
	}

	var file *os.File
	if config.ListFile != "" {
		file, err = fileutils.Open(config.ListFile)
		if err != nil {
			return nil, err
		}
	} else if config.JsonFile != "" {
		file, err = fileutils.Open(config.JsonFile)
		if err != nil {
			return nil, err
		}
	} else if fileutils.HasStdin() {
		file = os.Stdin
	}

	err = config.InitFile()
	if err != nil {
		return nil, err
	}
	config.FileSync = func() {
		if config.File != nil {
			config.File.Sync()
		}
	}

	if config.ListFile != "" || config.IsListInput {
		content, err := LoadFile(file)
		if err != nil {
			config.Close()
			return nil, err
		}
		config.IPlist = strings.Split(string(content), "\n")
	} else if config.JsonFile != "" || config.IsJsonInput {
		data := LoadResultFileWithKey(file, config.EffectiveKey())
		switch data.(type) {
		case parsers.GOGOResults:
			config.Results = data.(parsers.GOGOResults)
		case *ResultsData:
			config.Results = data.(*ResultsData).Data
		case *SmartResult:
			config.IPlist = data.(*SmartResult).List()
		default:
			config.Close()
			return nil, fmt.Errorf("not support result type, maybe use -l flag")
		}
	}

	if config.Results != nil && config.Filters != nil {
		var results parsers.GOGOResults
		if !config.FilterOr {
			results = config.Results
		}
		for _, filter := range config.Filters {
			if config.FilterOr {
				results = append(results, config.Results.FilterWithString(filter)...)
			} else {
				results = results.FilterWithString(filter)
			}
		}
		config.Results = results
	}
	err = config.InitIP()
	if err != nil {
		config.Close()
		return nil, err
	}
	// 初始化端口配置
	if config.Ports == "-" {
		config.PortList = utils.ParsePortsString(config.Ports)
		config.PortList = append(config.PortList, []string{"oxid", "icmp"}...)
	} else {
		config.PortList = utils.ParsePortsString(config.Ports)
	}

	// 如果指定端口超过100,则自动启用spray
	if len(config.PortList) > 500 && !config.NoSpray {
		if config.CIDRs.Count() == 1 {
			config.PortSpray = false
		} else {
			config.PortSpray = true
		}
	}

	// 初始化启发式扫描的端口探针
	if config.PortProbe != Default {
		config.PortProbeList = utils.ParsePortsString(config.PortProbe)
	}

	// 初始化ss模式ip探针,默认ss默认只探测ip为1的c段,可以通过-ipp参数指定,例如-ipp 1,254,253
	if config.IpProbe != Default {
		config.IpProbeList = iutils.Str2uintlist(config.IpProbe)
	} else {
		config.IpProbeList = DefaultIpProbe
	}

	return config, nil
}

func printTaskInfo(config *Config, taskname string) {
	logger := config.GetLogger()
	logger.Importantf("Current goroutines: %d, Version Level: %d,Exploit: %s, PortSpray: %t", config.Threads, config.RunnerOpt.VersionLevel, config.RunnerOpt.Exploit, config.PortSpray)
	if config.Results == nil {
		logger.Importantf("Start task %s ,total ports: %d , mod: %s", taskname, len(config.PortList), config.Mod)
		if len(config.PortList) > 100 {
			logger.Important("too much ports , only show top 100 ports: " + strings.Join(config.PortList[:100], ",") + "......")
		} else {
			logger.Important("ports: " + strings.Join(config.PortList, ","))
		}
	} else {
		logger.Importantf("Start results task: %s ,total target: %d", taskname, len(config.Results))
	}
}

func RunTask(config Config) {
	logger := config.GetLogger()
	taskname := config.GetTargetName()
	printTaskInfo(&config, taskname)
	switch config.Mod {
	case Default:
		createDefaultScan(config)
	case SMART, SUPERSMART, SUPERSMARTB:
		if config.CIDRs != nil {
			for _, cidr := range config.CIDRs {
				if config.Context().Err() != nil {
					return
				}
				if cidr.Ver == 4 {
					SmartMod(cidr, &config)
				} else {
					logger.Warnf("ipv6: %s not support smart mod, skipped", cidr.String())
				}
			}
		} else {
			logger.Warn("no validate ip/cidr")
		}
	default:
		createDefaultScan(config)
	}
}

func guessTime(targets interface{}, portcount, thread int) int {
	ipcount := 0

	switch targets.(type) {
	case utils.CIDRs:
		for _, cidr := range targets.(utils.CIDRs) {
			ipcount += cidr.Count()
		}
	case utils.CIDR:
		ipcount += targets.(*utils.CIDR).Count()
	case parsers.GOGOResults:
		ipcount = len(targets.(parsers.GOGOResults))
		portcount = 1
	default:
	}

	return (portcount*ipcount/thread)*4 + 4
}

func guessSmartTime(cidr *utils.CIDR, config Config) int {
	var spc, ippc int
	var mask int
	spc = len(config.PortProbeList)
	if config.IsCSmart() {
		ippc = 1
	} else {
		ippc = len(config.IpProbeList)
	}
	mask = cidr.Mask

	var count int
	if config.Mod == SMART || config.Mod == SUPERSMARTC {
		count = 2 << uint((32-mask)-1)
	} else {
		count = 2 << uint((32-mask)-9)
	}

	return (spc*ippc*count)/(config.Threads)*2 + 2
}
