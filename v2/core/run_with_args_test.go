package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chainreactors/gogo/v2/pkg"
	"github.com/chainreactors/utils/parsers"
)

func startTestHTTPServer(t *testing.T, title string) (string, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<html><head><title>%s</title></head><body>ok</body></html>", title)
	}))
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		srv.Close()
		t.Fatalf("split host port: %v", err)
	}
	return port, srv.Close
}

func reserveClosedLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	return port
}

func startMockRejectHTTPProxy(t *testing.T, statusLine string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					return
				}
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = http.ReadRequest(bufio.NewReader(c))
				_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", statusLine)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		close(done)
		_ = ln.Close()
		wg.Wait()
	}
}

func startMockTunnelHTTPProxy(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tunnel proxy: %v", err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					return
				}
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil || req.Method != http.MethodConnect {
					_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				targetConn, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer targetConn.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var copyWg sync.WaitGroup
				copyWg.Add(2)
				go func() {
					defer copyWg.Done()
					_, _ = io.Copy(targetConn, c)
					_ = targetConn.Close()
				}()
				go func() {
					defer copyWg.Done()
					_, _ = io.Copy(c, targetConn)
					_ = c.Close()
				}()
				copyWg.Wait()
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		close(done)
		_ = ln.Close()
		wg.Wait()
	}
}

func startHangingHTTPProxy(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hanging proxy: %v", err)
	}
	stop := make(chan struct{})
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				<-stop
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		close(stop)
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
}

func TestRunWithArgsRejectsInvalidFlag(t *testing.T) {
	var out bytes.Buffer

	err := RunWithArgs(context.Background(), []string{"--definitely-not-a-flag"}, RunOptions{
		Output: &out,
	})
	if err == nil {
		t.Fatal("expected invalid flag to return an error")
	}
	if !strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunWithArgsHelp(t *testing.T) {
	var out bytes.Buffer

	if err := RunWithArgs(context.Background(), []string{"--help"}, RunOptions{
		Output: &out,
	}); err != nil {
		t.Fatal(err)
	}

	if got := out.String(); !strings.Contains(got, "WIKI: https://chainreactors.github.io/wiki/gogo/") ||
		!strings.Contains(got, "gogo -i 1.1.1.1/24 -p top2,win,db -ev") {
		t.Fatalf("unexpected help output: %q", got)
	}
}

func TestRunWithArgsSequentialAndConcurrentIsolatedStatsAndLogs(t *testing.T) {
	port1, close1 := startTestHTTPServer(t, "svc-alpha")
	defer close1()
	port2, close2 := startTestHTTPServer(t, "svc-beta")
	defer close2()
	closedPort := reserveClosedLoopbackPort(t)

	var out1 bytes.Buffer
	var res1 []*parsers.GOGOResult
	if err := RunWithArgs(context.Background(), []string{
		"-i", "127.0.0.1", "-p", port1 + "," + closedPort, "-t", "4", "-d", "1",
	}, RunOptions{
		Output: &out1,
		OnResult: func(r *parsers.GOGOResult) {
			res1 = append(res1, r)
		},
	}); err != nil {
		t.Fatalf("sequential run 1 failed: %v", err)
	}
	if !strings.Contains(out1.String(), "Alived: 1, Total: 2") {
		t.Fatalf("sequential run 1 missing isolated counts, output:\n%s", out1.String())
	}
	if len(res1) != 1 || res1[0].Port != port1 {
		t.Fatalf("sequential run 1 unexpected results: %+v", res1)
	}

	var out2 bytes.Buffer
	var res2 []*parsers.GOGOResult
	if err := RunWithArgs(context.Background(), []string{
		"-i", "127.0.0.1", "-p", port2, "-t", "4", "-d", "1",
	}, RunOptions{
		Output: &out2,
		OnResult: func(r *parsers.GOGOResult) {
			res2 = append(res2, r)
		},
	}); err != nil {
		t.Fatalf("sequential run 2 failed: %v", err)
	}
	if !strings.Contains(out2.String(), "Alived: 1, Total: 1") {
		t.Fatalf("sequential run 2 counters leaked across runs, output:\n%s", out2.String())
	}
	if len(res2) != 1 || res2[0].Port != port2 {
		t.Fatalf("sequential run 2 unexpected results: %+v", res2)
	}

	var concOutA, concOutB bytes.Buffer
	var muA, muB sync.Mutex
	var concResA, concResB []*parsers.GOGOResult
	var errA, errB error

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errA = RunWithArgs(context.Background(), []string{
			"-i", "127.0.0.1", "-p", port1 + "," + closedPort, "-t", "4", "-d", "1",
		}, RunOptions{
			Output: &concOutA,
			OnResult: func(r *parsers.GOGOResult) {
				muA.Lock()
				concResA = append(concResA, r)
				muA.Unlock()
			},
		})
	}()
	go func() {
		defer wg.Done()
		errB = RunWithArgs(context.Background(), []string{
			"-i", "127.0.0.1", "-p", port2, "-t", "4", "-d", "1",
		}, RunOptions{
			Output: &concOutB,
			OnResult: func(r *parsers.GOGOResult) {
				muB.Lock()
				concResB = append(concResB, r)
				muB.Unlock()
			},
		})
	}()
	wg.Wait()

	if errA != nil {
		t.Fatalf("concurrent run A failed: %v", errA)
	}
	if errB != nil {
		t.Fatalf("concurrent run B failed: %v", errB)
	}
	if !strings.Contains(concOutA.String(), "Alived: 1, Total: 2") {
		t.Fatalf("concurrent run A unexpected counts:\n%s", concOutA.String())
	}
	if !strings.Contains(concOutB.String(), "Alived: 1, Total: 1") {
		t.Fatalf("concurrent run B unexpected counts:\n%s", concOutB.String())
	}
	if len(concResA) != 1 || concResA[0].Port != port1 {
		t.Fatalf("concurrent run A unexpected results: %+v", concResA)
	}
	if len(concResB) != 1 || concResB[0].Port != port2 {
		t.Fatalf("concurrent run B unexpected results: %+v", concResB)
	}
	if strings.Contains(concOutA.String(), "svc-beta") {
		t.Fatalf("concurrent run A output leaked run B logs:\n%s", concOutA.String())
	}
	if strings.Contains(concOutB.String(), "svc-alpha") {
		t.Fatalf("concurrent run B output leaked run A logs:\n%s", concOutB.String())
	}
}

func startMockSocks5RejectProxy(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5 proxy: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				r := bufio.NewReader(c)
				greeting := make([]byte, 2)
				if _, err := io.ReadFull(r, greeting); err != nil {
					return
				}
				if _, err := r.Discard(int(greeting[1])); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				request := make([]byte, 4)
				if _, err := io.ReadFull(r, request); err != nil {
					return
				}
				switch request[3] {
				case 1:
					_, _ = r.Discard(4)
				case 3:
					hostLen, err := r.ReadByte()
					if err != nil {
						return
					}
					_, _ = r.Discard(int(hostLen))
				case 4:
					_, _ = r.Discard(16)
				}
				_, _ = r.Discard(2)
				_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestRunWithArgsProxyWarningsCountOnlyProxyFaults(t *testing.T) {
	port1, close1 := startTestHTTPServer(t, "proxy-target-1")
	defer close1()
	port2, close2 := startTestHTTPServer(t, "proxy-target-2")
	defer close2()

	badGatewayAddr, closeBadGateway := startMockRejectHTTPProxy(t, "502 Bad Gateway")
	defer closeBadGateway()
	authRequiredAddr, closeAuthRequired := startMockRejectHTTPProxy(t, "407 Proxy Authentication Required")
	defer closeAuthRequired()
	rateLimitedAddr, closeRateLimited := startMockRejectHTTPProxy(t, "429 Too Many Requests")
	defer closeRateLimited()
	socksRejectAddr, closeSocksReject := startMockSocks5RejectProxy(t)
	defer closeSocksReject()
	tunnelAddr, closeTunnel := startMockTunnelHTTPProxy(t)
	defer closeTunnel()

	cases := []struct {
		name       string
		proxy      string
		alived     int
		proxyFault string
		rateLimit  string
	}{
		{name: "connect refused upstream", proxy: "http://" + badGatewayAddr},
		{name: "socks target rejected", proxy: "socks5://" + socksRejectAddr},
		{name: "healthy tunnel", proxy: "http://" + tunnelAddr, alived: 2},
		{name: "proxy unreachable", proxy: "http://127.0.0.1:" + reserveClosedLoopbackPort(t), proxyFault: "connection refused"},
		{name: "proxy auth required", proxy: "http://" + authRequiredAddr, proxyFault: "407 Proxy Authentication Required"},
		{name: "proxy tls failed", proxy: "https://" + badGatewayAddr, proxyFault: "first record does not look like a TLS handshake"},
		{name: "proxy rate limited", proxy: "http://" + rateLimitedAddr, rateLimit: "429 Too Many Requests"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := RunWithArgs(context.Background(), []string{
				"-i", "127.0.0.1", "-p", port1 + "," + port2,
				"--proxy", tc.proxy,
				"-t", "2", "-d", "1",
			}, RunOptions{Output: &out}); err != nil {
				t.Fatalf("scan returned error: %v", err)
			}
			got := out.String()
			if want := fmt.Sprintf("Alived: %d, Total: 2", tc.alived); !strings.Contains(got, want) {
				t.Fatalf("expected %q in output:\n%s", want, got)
			}
			assertWarning(t, got, "Proxy dial failures: 2/2", tc.proxyFault)
			assertWarning(t, got, "Proxy rate limited: 2/2", tc.rateLimit)
		})
	}
}

func assertWarning(t *testing.T, output, prefix, sample string) {
	t.Helper()
	if sample == "" {
		if strings.Contains(output, prefix[:strings.Index(prefix, ":")]) {
			t.Fatalf("did not expect %q warning, got:\n%s", prefix, output)
		}
		return
	}
	if !strings.Contains(output, prefix) || !strings.Contains(output, sample) {
		t.Fatalf("expected %q warning with sample %q, got:\n%s", prefix, sample, output)
	}
}

func TestRunWithArgsCapturesPrintVersionAndFormatOutput(t *testing.T) {
	t.Run("print port with BeforeInit resource provider", func(t *testing.T) {
		defer pkg.ResetResourceProvider()
		var out bytes.Buffer
		beforeInitCalled := false
		customPortYAML := []byte("- name: custom_preset\n  ports:\n    - \"18080\"\n  tags:\n    - custom_tag\n")
		err := RunWithArgs(context.Background(), []string{"-P", "port"}, RunOptions{
			Output: &out,
			BeforeInit: func() error {
				beforeInitCalled = true
				pkg.SetResourceProvider(func(typ string) []byte {
					if typ == "port" {
						return customPortYAML
					}
					return nil
				})
				return nil
			},
		})
		if err != nil {
			t.Fatalf("-P port failed: %v", err)
		}
		if !beforeInitCalled {
			t.Fatal("expected BeforeInit to run before Prepare for -P port")
		}
		got := out.String()
		if !strings.Contains(got, "custom_preset") || !strings.Contains(got, "18080") {
			t.Fatalf("expected -P port to capture provider output, got: %q", got)
		}
	})

	t.Run("print port default embedded", func(t *testing.T) {
		var out bytes.Buffer
		if err := RunWithArgs(context.Background(), []string{"-P", "port"}, RunOptions{
			Output: &out,
		}); err != nil {
			t.Fatalf("-P port failed: %v", err)
		}
		got := out.String()
		if !strings.Contains(got, "top1") || !strings.Contains(got, "http") {
			t.Fatalf("unexpected -P port output: %q", got)
		}
	})

	t.Run("print extract", func(t *testing.T) {
		var out bytes.Buffer
		if err := RunWithArgs(context.Background(), []string{"-P", "extract"}, RunOptions{
			Output: &out,
		}); err != nil {
			t.Fatalf("-P extract failed: %v", err)
		}
		got := out.String()
		if !strings.Contains(got, "name\tregexp") || len(strings.TrimSpace(got)) < 20 {
			t.Fatalf("unexpected -P extract output: %q", got)
		}
	})

	t.Run("version", func(t *testing.T) {
		origVer := ver
		ver = "v2.test-embedded"
		defer func() { ver = origVer }()

		var out bytes.Buffer
		if err := RunWithArgs(context.Background(), []string{"--version"}, RunOptions{
			Output: &out,
		}); err != nil {
			t.Fatalf("--version failed: %v", err)
		}
		if got := strings.TrimSpace(out.String()); got != "v2.test-embedded" {
			t.Fatalf("unexpected --version output: %q", got)
		}
	})

	t.Run("format json", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "sample.jsonl")
		content := `{"ip":"127.0.0.1","ports":"8080","mod":"default","exploit":"none","json_type":"scan","version_level":0}
{"ip":"127.0.0.1","port":"8080","protocol":"http","status":"200","title":"demo"}
["done"]
`
		if err := os.WriteFile(input, []byte(content), 0644); err != nil {
			t.Fatalf("write input: %v", err)
		}

		var out bytes.Buffer
		if err := RunWithArgs(context.Background(), []string{"-F", input, "-o", "json"}, RunOptions{
			Output: &out,
		}); err != nil {
			t.Fatalf("-F -o json failed: %v", err)
		}

		got := out.String()
		if !strings.Contains(got, "Scan Target:") {
			t.Fatalf("expected config header in -F output, got: %q", got)
		}
		idx := strings.Index(got, "{")
		if idx == -1 {
			t.Fatalf("expected JSON payload in -F output, got: %q", got)
		}
		var parsed parsers.GOGOData
		if err := json.Unmarshal([]byte(got[idx:]), &parsed); err != nil {
			t.Fatalf("unmarshal -F -o json output failed: %v, raw: %q", err, got[idx:])
		}
		if len(parsed.Data) != 1 || parsed.Data[0].Ip != "127.0.0.1" || parsed.Data[0].Port != "8080" {
			t.Fatalf("unexpected parsed -F data: %+v", parsed.Data)
		}
	})
}

func TestRunWithArgsFileOutputCompressionCompatibility(t *testing.T) {
	port, closeSrv := startTestHTTPServer(t, "file-compat")
	defer closeSrv()

	plaintextCases := []struct {
		name      string
		filename  string
		extraArgs []string
	}{
		{name: "jsonl default", filename: "out.jsonl"},
		{name: "jsonl explicit -O jl", filename: "out-explicit.jsonl", extraArgs: []string{"-O", "jl"}},
		{name: "json explicit -O jl", filename: "out-explicit.json", extraArgs: []string{"-O", "jl"}},
		{name: "ndjson default", filename: "out.ndjson"},
	}

	for _, tc := range plaintextCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, tc.filename)
			args := []string{"-i", "127.0.0.1", "-p", port, "-t", "2", "-d", "1", "-f", outPath}
			args = append(args, tc.extraArgs...)

			var out bytes.Buffer
			if err := RunWithArgs(context.Background(), args, RunOptions{Output: &out}); err != nil {
				t.Fatalf("RunWithArgs failed: %v", err)
			}
			if !strings.Contains(out.String(), "Results: "+outPath) {
				t.Fatalf("missing Results line in output:\n%s", out.String())
			}

			raw, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read output file: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) < 2 {
				t.Fatalf("expected header + result JSONL lines, got %d lines: %q", len(lines), string(raw))
			}
			foundPort := false
			for i, line := range lines {
				var obj map[string]interface{}
				if err := json.Unmarshal([]byte(line), &obj); err != nil {
					t.Fatalf("line %d is not plaintext JSON: %v (line=%q)", i, err, line)
				}
				if obj["ip"] == "127.0.0.1" && obj["port"] == port {
					foundPort = true
				}
			}
			if !foundPort {
				t.Fatalf("expected result for 127.0.0.1:%s in %q", port, string(raw))
			}
		})
	}

	compressedCases := []struct {
		name      string
		filename  string
		extraArgs []string
		autoFile  bool
	}{
		{name: "dat default", filename: "out.dat"},
		{name: "dat explicit -O jl", filename: "out-explicit.dat", extraArgs: []string{"-O", "jl"}},
		{name: "autofile --af", autoFile: true, extraArgs: []string{"--af"}},
	}

	for _, tc := range compressedCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"-i", "127.0.0.1", "-p", port, "-t", "2", "-d", "1"}
			var outPath string
			if tc.autoFile {
				args = append(args, "--path", dir)
				args = append(args, tc.extraArgs...)
			} else {
				outPath = filepath.Join(dir, tc.filename)
				args = append(args, "-f", outPath)
				args = append(args, tc.extraArgs...)
			}

			var out bytes.Buffer
			if err := RunWithArgs(context.Background(), args, RunOptions{Output: &out}); err != nil {
				t.Fatalf("RunWithArgs failed: %v", err)
			}

			if tc.autoFile {
				for _, line := range strings.Split(out.String(), "\n") {
					if idx := strings.Index(line, "Results: "); idx != -1 {
						rest := strings.TrimSpace(line[idx+len("Results: "):])
						if comma := strings.Index(rest, ","); comma != -1 {
							rest = strings.TrimSpace(rest[:comma])
						}
						outPath = rest
						break
					}
				}
				if outPath == "" {
					t.Fatalf("could not locate autofile Results path in output:\n%s", out.String())
				}
			}

			raw, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("read compressed output file %s: %v", outPath, err)
			}
			if len(raw) == 0 {
				t.Fatal("compressed output file is empty")
			}
			firstLine := strings.SplitN(string(raw), "\n", 2)[0]
			var plainCheck map[string]interface{}
			if json.Unmarshal([]byte(firstLine), &plainCheck) == nil {
				t.Fatalf("expected %s to remain compressed, but got plaintext JSON: %q", outPath, firstLine)
			}

			decoded := pkg.LoadResultFile(bytes.NewReader(raw))
			rd, ok := decoded.(*pkg.ResultsData)
			if !ok || rd == nil || len(rd.Data) != 1 {
				t.Fatalf("failed to decode compressed file %s via LoadResultFile: got %#v", outPath, decoded)
			}
			if rd.Data[0].Ip != "127.0.0.1" || rd.Data[0].Port != port {
				t.Fatalf("unexpected decoded result: %+v", rd.Data[0])
			}
		})
	}
}

func TestRunWithArgsCancelAndNoLockFile(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	workDir := t.TempDir()
	if err := os.Chdir(workDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	hangProxyAddr, closeHangProxy := startHangingHTTPProxy(t)
	defer closeHangProxy()

	outFile := filepath.Join(workDir, "canceled.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	ports := make([]string, 0, 20)
	for p := 10001; p <= 10020; p++ {
		ports = append(ports, strconv.Itoa(p))
	}

	var out bytes.Buffer
	start := time.Now()
	runErr := RunWithArgs(ctx, []string{
		"-i", "192.0.2.1",
		"-p", strings.Join(ports, ","),
		"--proxy", "http://" + hangProxyAddr,
		"-t", "4",
		"-d", "5",
		"-f", outFile,
	}, RunOptions{
		Output: &out,
	})
	elapsed := time.Since(start)

	if !errors.Is(runErr, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", runErr)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("RunWithArgs took too long to cancel: %v", elapsed)
	}

	if _, err := os.Stat(filepath.Join(workDir, logFile)); !os.IsNotExist(err) {
		t.Fatalf("expected no %s in working directory, stat err=%v", logFile, err)
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("expected output file to be synced and readable after cancel: %v", err)
	}
	firstLine := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
	var header map[string]interface{}
	if err := json.Unmarshal([]byte(firstLine), &header); err != nil {
		t.Fatalf("expected valid JSON header synced to %s, got %q: %v", outFile, firstLine, err)
	}
	if header["json_type"] != "scan" {
		t.Fatalf("unexpected header json_type: %v", header["json_type"])
	}
}

func TestConfigureRunnerProxyPropagatesParentContextAndCancels(t *testing.T) {
	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	var capturedCtx context.Context
	opt := &pkg.RunnerOption{Ctx: parentCtx}
	configureRunnerProxy(parentCtx, opt, func(ctx context.Context, network, address string) (net.Conn, error) {
		capturedCtx = ctx
		return nil, errors.New("stub error")
	})

	_, _ = opt.ProxyDialTimeout("tcp", "127.0.0.1:80", 5*time.Second)
	if capturedCtx == nil {
		t.Fatal("expected dialContext to receive context")
	}
	select {
	case <-capturedCtx.Done():
	default:
		t.Fatal("expected ProxyDialTimeout to cancel derived context on return")
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	opt2 := &pkg.RunnerOption{Ctx: cancelCtx}
	configureRunnerProxy(cancelCtx, opt2, func(ctx context.Context, network, address string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})

	errCh := make(chan error, 1)
	go func() {
		_, err := opt2.ProxyDialTimeout("tcp", "127.0.0.1:80", 10*time.Second)
		errCh <- err
	}()
	<-started
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on parent cancel, got: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ProxyDialTimeout did not react to parent context cancellation")
	}
}
