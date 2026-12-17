package core

import (
	"context"
	"fmt"
	"net"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/gogo/v2/engine"
	. "github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/utils"
	"github.com/panjf2000/ants/v2"
)

func recordAlive(config *Config) {
	atomic.AddInt32(&Opt.AliveSum, 1)
	if config != nil {
		config.RecordAlive()
	}
}

func loadAliveSum(config *Config) int32 {
	if stats := config.EffectiveStats(); stats != nil {
		return stats.LoadAlive()
	}
	return atomic.LoadInt32(&Opt.AliveSum)
}

func loadRunSum(config *Config) int32 {
	if stats := config.EffectiveStats(); stats != nil {
		return stats.LoadRun()
	}
	return atomic.LoadInt32(&engine.RunSum)
}

func drainWithContext(ctx context.Context, ch <-chan targetConfig, fn func(targetConfig)) {
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case t, ok := <-ch:
			if !ok {
				return
			}
			fn(t)
		}
	}
}

type targetConfig struct {
	ip      string
	port    string
	hosts   []string
	fingers common.Frameworks
}

func (tc *targetConfig) NewResult() *Result {
	result := NewResult(tc.ip, tc.port)
	if tc.hosts != nil {
		if len(tc.hosts) == 1 {
			result.CurrentHost = tc.hosts[0]
		}
		result.HttpHosts = tc.hosts
	}
	if tc.fingers != nil {
		result.Frameworks = tc.fingers
	}
	//if plugin.RunOpt.SuffixStr != "" && !strings.HasPrefix(plugin.RunOpt.SuffixStr, "/") {
	//	result.Uri = "/" + plugin.RunOpt.SuffixStr
	//}
	return result
}

// 直接扫描
func DefaultMod(targets interface{}, config Config) {
	logger := config.GetLogger()
	// 输出预估时间
	logger.Importantf("Default Scan is expected to take %d seconds", guessTime(targets, len(config.PortList), config.Threads))
	var wgs sync.WaitGroup
	targetGen := NewTargetGenerator(config)
	targetCh := targetGen.generatorDispatch(targets, config.PortList)
	ctx := config.Context()
	pluginDebug := (config.RunnerOpt != nil && config.RunnerOpt.PluginDebug) || (!config.Embedded && Opt.PluginDebug)
	scanPool, _ := ants.NewPoolWithFunc(config.Threads, func(i interface{}) {
		defer wgs.Done()
		if ctx.Err() != nil {
			return
		}
		tc := i.(targetConfig)
		result := tc.NewResult()
		engine.Dispatch(config.RunnerOpt, result)
		if result.Open {
			recordAlive(&config)
			if config.ResultCallback != nil {
				config.ResultCallback(result)
			}

			if !result.Filtered {
				// 如果以及被过滤, 不需要进行进一步过滤
				result.Filter(config.OutputFilters)
			}

			if result.Filtered {
				logger.Debug("[filtered] " + output(result, config.Outputf, config.OutputDelimiter))
			} else {
				logger.Console(output(result, config.Outputf, config.OutputDelimiter))
			}
			// 文件输出
			if config.File != nil {
				if !config.File.IsInitialized() {
					logger.Important("init file: " + config.File.GetFilename())
				}
				config.File.WriteString(output(result, config.FileOutputf, config.OutputDelimiter))
			}
		} else if result.Error != "" {
			logger.Debugf("%s stat: %s, errmsg: %s", result.GetTarget(), PortStat[result.ErrStat], result.Error)
		}
	}, ants.WithPanicHandler(func(err interface{}) {
		if pluginDebug {
			debug.PrintStack()
		}
	}))
	defer scanPool.Release()

	drainWithContext(ctx, targetCh, func(t targetConfig) {
		wgs.Add(1)
		_ = scanPool.Invoke(t)
	})
	wgs.Wait()
	if ctx.Err() != nil {
		config.SyncFile()
	}
}

func SmartMod(target *utils.CIDR, config *Config) {
	if config.Context().Err() != nil {
		return
	}
	logger := config.GetLogger()
	// 初始化mask
	var mask int
	switch config.Mod {
	case SUPERSMART, SUPERSMARTB:
		// sc, ss
		if target.Mask > 16 {
			logger.Error(target.String() + " is less than B class, skipped")
		}
		mask = 16
		if config.PortProbe == Default {
			config.PortProbeList = DefaultSuperSmartPortProbe
		}
	default:
		// s
		if target.Mask > 24 {
			logger.Error(target.String() + " is less than C class, skipped")
			return
		}
		mask = 24
		if config.PortProbe == Default {
			config.PortProbeList = DefaultSmartPortProbe
		}
	}
	spended := guessSmartTime(target, *config)
	logger.Importantf("Spraying %s with %s, Estimated to take %d seconds", target, config.Mod, spended)
	var wg sync.WaitGroup

	//var ipChannel chan string
	targetGen := NewTargetGenerator(*config)
	temp := targetGen.ipGenerator.alivedMap

	// 输出启发式扫描探针
	probeconfig := fmt.Sprintf("Smart port probes: %s ", strings.Join(config.PortProbeList, ","))
	if config.IsBSmart() {
		probeconfig += ", Smart IP probes: " + fmt.Sprintf("%v", config.IpProbeList)
	}
	logger.Important(probeconfig)

	tcChannel := targetGen.smartGenerator(target, config.PortProbeList, config.Mod)

	ctx := config.Context()
	scanPool, _ := ants.NewPoolWithFunc(config.Threads, func(i interface{}) {
		defer wg.Done()
		if ctx.Err() != nil {
			return
		}
		tc := i.(targetConfig)
		result := NewResult(tc.ip, tc.port)
		result.SmartProbe = true
		engine.Dispatch(config.RunnerOpt, result)

		if result.Open {
			logger.Debug("cidr scan , " + result.String())
			cidrAlived(config, result.Ip, temp, mask)
		} else if result.Error != "" {
			logger.Debugf("%s stat: %s, errmsg: %s", result.GetTarget(), PortStat[result.ErrStat], result.Error)
		}
	})
	defer scanPool.Release()
	drainWithContext(ctx, tcChannel, func(t targetConfig) {
		wg.Add(1)
		_ = scanPool.Invoke(t)
	})
	wg.Wait()
	if ctx.Err() != nil {
		config.SyncFile()
	}

	var iplist utils.CIDRs
	temp.Range(func(ip, _ interface{}) bool {
		iplist = append(iplist, utils.NewCIDR(ip.(string), mask))
		return true
	})

	// 网段排序
	if len(iplist) > 0 {
		sort.Sort(iplist)
	} else {
		return
	}

	logger.Importantf("Smart scan: %s finished, found %d alive cidrs", target, len(iplist))
	if config.IsBSmart() {
		WriteSmartResult(config.SmartBFile, target.String(), iplist.Strings())
	}
	if config.IsCSmart() {
		WriteSmartResult(config.SmartCFile, target.String(), iplist.Strings())
	}

	if config.NoScan || config.Mod == SUPERSMARTC {
		// -no 被设置的时候停止后续扫描
		return
	}
	createDeclineScan(iplist, *config)
}

func AliveMod(targets interface{}, config Config) {
	logger := config.GetLogger()
	if !Win && !Root {
		// linux的普通用户无权限使用icmp或arp扫描
		logger.Warn("must be *unix's root, skipped ping/arp spray")
		DefaultMod(targets, config)
		return
	}

	var wgs sync.WaitGroup
	ctx := config.Context()
	logger.Importantf("Alived spray task is expected to take %d seconds",
		guessTime(targets, len(config.AliveSprayMod), config.Threads))
	targetGen := NewTargetGenerator(config)
	alivedmap := targetGen.ipGenerator.alivedMap
	targetCh := targetGen.generatorDispatch(targets, config.AliveSprayMod)
	scanPool, _ := ants.NewPoolWithFunc(config.Threads, func(i interface{}) {
		defer wgs.Done()
		if ctx.Err() != nil {
			return
		}
		aliveScan(config.RunnerOpt, i.(targetConfig), alivedmap)
	})
	defer scanPool.Release()

	drainWithContext(ctx, targetCh, func(t targetConfig) {
		wgs.Add(1)
		_ = scanPool.Invoke(t)
	})
	wgs.Wait()
	if ctx.Err() != nil {
		config.SyncFile()
	}

	var iplist []string
	alivedmap.Range(func(ip, _ interface{}) bool {
		iplist = append(iplist, ip.(string))
		return true
	})

	if len(iplist) == 0 {
		logger.Important("not found any alived ip")
		return
	}
	logger.Importantf("found %d alived ips", len(iplist))
	if config.AliveFile != nil {
		WriteSmartResult(config.AliveFile, "alive", iplist)
	}
	if config.Context().Err() != nil {
		return
	}
	DefaultMod(utils.ParseIPs(iplist).CIDRs(), config)
}

func aliveScan(opt *RunnerOption, tc targetConfig, temp *sync.Map) {
	result := NewResult(tc.ip, tc.port)
	result.SmartProbe = true
	engine.Dispatch(opt, result)

	if result.Open {
		opt.GetLogger().Debug("alive scan, " + result.String())
		temp.Store(result.Ip, true)
		atomic.AddInt32(&Opt.AliveSum, 1)
		opt.RecordAlive()
	}
}

func cidrAlived(config *Config, ip string, temp *sync.Map, mask int) {
	i := net.ParseIP(ip)
	alivecidr := i.Mask(net.CIDRMask(mask, 32)).String()
	_, ok := temp.Load(alivecidr)
	if !ok {
		temp.Store(alivecidr, 1)
		config.GetLogger().Importantf("Found %s/%d", ip, mask)
		recordAlive(config)
	}
}

func createDefaultScan(config Config) {
	if config.Results != nil {
		DefaultMod(config.Results, config)
	} else {
		if config.HasAlivedScan() {
			AliveMod(config.CIDRs, config)
		} else {
			DefaultMod(config.CIDRs, config)
		}
	}
}

func createDeclineScan(cidrs utils.CIDRs, config Config) {
	logger := config.GetLogger()
	// 启发式扫描逐步降级,从喷洒B段到喷洒C段到默认扫描
	if config.Mod == SUPERSMART {
		// 如果port数量为1, 直接扫描的耗时小于启发式
		// 如果port数量为2, 直接扫描的耗时约等于启发式扫描
		// 因此, 如果post数量小于等于2, 则直接使用defaultScan
		config.Mod = SMART
		if len(config.PortList) <= 3 {
			logger.Important("ports less than 3, skipped smart scan.")
			if config.HasAlivedScan() {
				AliveMod(config.CIDRs, config)
			} else {
				DefaultMod(config.CIDRs, config)
			}
		} else {
			spended := guessSmartTime(cidrs[0], config)
			logger.Importantf("Every smartscan subtask is expected to take %d seconds, total found %d B Class CIDRs about %d s", spended, len(cidrs), spended*len(cidrs))
			for _, ip := range cidrs {
				if config.Context().Err() != nil {
					return
				}
				tmpalive := loadAliveSum(&config)
				SmartMod(ip, &config)
				logger.Importantf("Found %d assets from CIDR %s", loadAliveSum(&config)-tmpalive, ip)
				config.SyncFile()
			}
		}
	} else if config.Mod == SUPERSMARTB {
		config.Mod = SUPERSMARTC
		spended := guessSmartTime(cidrs[0], config)
		logger.Importantf("Every smartscan subtask is expected to take %d seconds, total found %d B Class CIDRs about %d s", spended, len(cidrs), spended*len(cidrs))

		for _, ip := range cidrs {
			if config.Context().Err() != nil {
				return
			}
			SmartMod(ip, &config)
		}
	} else {
		config.Mod = Default
		if config.HasAlivedScan() {
			AliveMod(cidrs, config)
		} else {
			DefaultMod(cidrs, config)
		}
	}
}
