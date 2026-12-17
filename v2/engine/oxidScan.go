package engine

import (
	"strings"

	"github.com/chainreactors/gogo/v2/pkg"
)

var oxid1 = pkg.Decode("YmXgZhZgYGDwYGBgYGRgYNghsAPEBbNB5JF/f2YmBEkL7D7NsIpB0aQKJMoS29H1Wuak4PwXHAzaAh4JTAwMDAAAAAD//w==")
var oxid2 = pkg.Decode("YmVgYBZgYGCQYGBgYGSAAVYGAAAAAP//")

// -default
func OXIDScan(opt *pkg.RunnerOption, result *pkg.Result) {
	result.Port = "135"
	target := result.GetTarget()
	conn, err := pkg.NewSocketWithDialer("tcp", target, opt.Delay, opt.SocketDialTimeout())
	if err != nil {
		result.Error = err.Error()
		opt.RecordDialError(err)
		return
	}
	defer conn.Close()
	result.Open = true
	recv, err := conn.Request(oxid1, 4096)
	if err != nil {
		return
	}

	recv, err = conn.Request(oxid2, 4096)
	if err != nil {
		return
	}

	recvStr := string(recv)
	if len(recvStr) < 42 {
		return
	}
	recvStr_v2 := recvStr[42:]
	packet_v2_end := strings.Index(recvStr_v2, "\x09\x00\xff\xff\x00\x00")
	if packet_v2_end == -1 {
		return
	}
	packet_v2 := recvStr_v2[:packet_v2_end]
	packet_v2 = strings.Replace(packet_v2, "\x00", "", -1)
	hostname_list := strings.Split(packet_v2, "\x07")

	result.Host = hostname_list[0]
	result.Title += strings.Join(hostname_list[1:], ",")
	result.Status = "OXID"
	result.Port = "135 (oxid)"
	result.Protocol = "wmi"
	return
}
