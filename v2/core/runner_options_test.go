package core

import (
	"strings"
	"testing"

	"github.com/chainreactors/gogo/v2/pkg"
)

func TestOutputJSONAppendsNewline(t *testing.T) {
	res := pkg.NewResult("10.0.0.1", "80")
	for _, format := range []string{"json", "j", "jl", "jsonlines"} {
		got := output(res, format, "\t")
		if !strings.HasSuffix(got, "\n") {
			t.Fatalf("output(format=%q) = %q, want trailing newline", format, got)
		}
	}
}

func TestPrepareConfigKeepsNoScan(t *testing.T) {
	runner := Runner{}
	runner.NoScan = true
	runner.PrepareConfig()

	if !runner.Config.NoScan {
		t.Fatal("PrepareConfig dropped -n/--no")
	}
}

func TestPrepareConfigFileExtensionAndCompression(t *testing.T) {
	tests := []struct {
		name           string
		filename       string
		fileOutputf    string
		autoFile       bool
		hiddenFile     bool
		disableComp    bool
		wantFormat     string
		wantCompressed bool
	}{
		{
			name:           "jsonl inferred plaintext",
			filename:       "out.jsonl",
			fileOutputf:    "default",
			wantFormat:     "jl",
			wantCompressed: false,
		},
		{
			name:           "ndjson inferred plaintext",
			filename:       "out.ndjson",
			fileOutputf:    "default",
			wantFormat:     "jl",
			wantCompressed: false,
		},
		{
			name:           "jsonl with explicit -O jl stays plaintext",
			filename:       "out.jsonl",
			fileOutputf:    "jl",
			wantFormat:     "jl",
			wantCompressed: false,
		},
		{
			name:           "json with explicit -O jl stays plaintext",
			filename:       "out.json",
			fileOutputf:    "jl",
			wantFormat:     "jl",
			wantCompressed: false,
		},
		{
			name:           "csv with explicit -O csv stays plaintext",
			filename:       "out.csv",
			fileOutputf:    "csv",
			wantFormat:     "csv",
			wantCompressed: false,
		},
		{
			name:           "txt with explicit -O full stays plaintext",
			filename:       "out.txt",
			fileOutputf:    "full",
			wantFormat:     "full",
			wantCompressed: false,
		},
		{
			name:           "dat keeps default compression",
			filename:       "out.dat",
			fileOutputf:    "default",
			wantFormat:     "jl",
			wantCompressed: true,
		},
		{
			name:           "dat with explicit -O jl keeps compression",
			filename:       "out.dat",
			fileOutputf:    "jl",
			wantFormat:     "jl",
			wantCompressed: true,
		},
		{
			name:           "dat with -C disables compression",
			filename:       "out.dat",
			fileOutputf:    "jl",
			disableComp:    true,
			wantFormat:     "jl",
			wantCompressed: false,
		},
		{
			name:           "autofile keeps compression",
			filename:       "",
			fileOutputf:    "default",
			autoFile:       true,
			wantFormat:     "jl",
			wantCompressed: true,
		},
		{
			name:           "hiddenfile keeps compression",
			filename:       "",
			fileOutputf:    "jl",
			hiddenFile:     true,
			wantFormat:     "jl",
			wantCompressed: true,
		},
		{
			name:           "jsonl with explicit -O jl and --af stays plaintext",
			filename:       "out.jsonl",
			fileOutputf:    "jl",
			autoFile:       true,
			wantFormat:     "jl",
			wantCompressed: false,
		},
		{
			name:           "jsonl with explicit -O jl and --hf stays plaintext",
			filename:       "out.jsonl",
			fileOutputf:    "jl",
			hiddenFile:     true,
			wantFormat:     "jl",
			wantCompressed: false,
		},
		{
			name:           "extensionless file with -O jl keeps compression",
			filename:       "out",
			fileOutputf:    "jl",
			wantFormat:     "jl",
			wantCompressed: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Runner{
				OutputOption: OutputOption{
					Filename:    tc.filename,
					FileOutputf: tc.fileOutputf,
					Outputf:     "default",
					AutoFile:    tc.autoFile,
					HiddenFile:  tc.hiddenFile,
					Compress:    tc.disableComp,
				},
			}
			r.PrepareConfig()
			if r.Config.FileOutputf != tc.wantFormat {
				t.Fatalf("FileOutputf = %q, want %q", r.Config.FileOutputf, tc.wantFormat)
			}
			if r.Config.Compress != tc.wantCompressed {
				t.Fatalf("Compress = %v, want %v", r.Config.Compress, tc.wantCompressed)
			}
		})
	}
}
