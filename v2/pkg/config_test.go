package pkg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chainreactors/utils/parsers"
)

func TestConfigValidateRejectsFilePathInOutputFormat(t *testing.T) {
	tests := []struct {
		name        string
		outputf     string
		fileOutputf string
		wantErr     string
	}{
		{
			name:        "slash path in -o",
			outputf:     "tmp/results.txt",
			fileOutputf: Default,
			wantErr:     "use -f tmp/results.txt -O jl",
		},
		{
			name:        "extensionless path with slash in -o",
			outputf:     "tmp/gogo_scan",
			fileOutputf: Default,
			wantErr:     "use -f tmp/gogo_scan -O jl",
		},
		{
			name:        "jsonl filename in -o",
			outputf:     "results.jsonl",
			fileOutputf: Default,
			wantErr:     "use -f results.jsonl -O jl",
		},
		{
			name:        "filepath in -O",
			outputf:     "full",
			fileOutputf: "out/results.jsonl",
			wantErr:     "use -f out/results.jsonl -O jl",
		},
		{
			name:        "valid format jl",
			outputf:     "jl",
			fileOutputf: "jl",
		},
		{
			name:        "unknown non-path token still warns without error",
			outputf:     "customtoken",
			fileOutputf: Default,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				GOGOConfig:  &parsers.GOGOConfig{IP: "10.0.0.1", Ports: "80", Mod: Default},
				Outputf:     tc.outputf,
				FileOutputf: tc.fileOutputf,
			}
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestInitFileFlushesPlaintextHeaderImmediately(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "scan.jsonl")
	cfg := Config{
		GOGOConfig:        &parsers.GOGOConfig{IP: "10.0.0.1", Ports: "80", Mod: Default},
		Filename:          outPath,
		FileOutputf:       "jl",
		Compress:          false,
		DisableSignalHook: true,
	}
	if err := cfg.InitFile(); err != nil {
		t.Fatalf("InitFile() error = %v", err)
	}
	defer cfg.Close()

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", outPath, err)
	}
	if !strings.Contains(string(data), `"json_type":"scan"`) {
		t.Fatalf("plaintext header not flushed before Close(), got %q", string(data))
	}

	sampleLine := "{\"ip\":\"10.0.0.1\",\"port\":\"80\",\"status\":\"200\"}\n"
	if _, err := cfg.File.WriteString(sampleLine); err != nil {
		t.Fatalf("WriteString() error = %v", err)
	}
	data, err = os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile(%q) after WriteString error = %v", outPath, err)
	}
	if !strings.Contains(string(data), `"ip":"10.0.0.1"`) {
		t.Fatalf("plaintext result line not flushed before Close(), got %q", string(data))
	}
}
