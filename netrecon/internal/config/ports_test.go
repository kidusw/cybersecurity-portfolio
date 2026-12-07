package config

import (
	"slices"
	"testing"
)

func TestParsePorts(t *testing.T) {
	tests := []struct {
		name    string
		spec    string
		want    []int
		wantLen int // checked instead of want when want is nil
		wantErr bool
	}{
		{name: "single", spec: "22", want: []int{22}},
		{name: "list", spec: "443,22,80", want: []int{22, 80, 443}},
		{name: "spaces", spec: " 22 , 80 ", want: []int{22, 80}},
		{name: "range", spec: "20-23", want: []int{20, 21, 22, 23}},
		{name: "one-port range", spec: "80-80", want: []int{80}},
		{name: "full range", spec: "1-65535", wantLen: 65535},
		{name: "first 1024", spec: "1-1024", wantLen: 1024},
		{name: "duplicates removed", spec: "80,80,79-81", want: []int{79, 80, 81}},
		{name: "top100", spec: "top100", wantLen: 100},
		{name: "top100 any case", spec: "TOP100", wantLen: 100},
		{name: "top100 plus extra", spec: "top100,65000", wantLen: 101},
		{name: "top100 overlap", spec: "top100,22,80", wantLen: 100},

		{name: "empty", spec: "", wantErr: true},
		{name: "blank", spec: "   ", wantErr: true},
		{name: "empty entry", spec: "22,,80", wantErr: true},
		{name: "trailing comma", spec: "22,", wantErr: true},
		{name: "zero", spec: "0", wantErr: true},
		{name: "too high", spec: "65536", wantErr: true},
		{name: "negative", spec: "-1", wantErr: true},
		{name: "not a number", spec: "ssh", wantErr: true},
		{name: "reversed range", spec: "100-1", wantErr: true},
		{name: "open-ended range", spec: "1000-", wantErr: true},
		{name: "range past max", spec: "65000-70000", wantErr: true},
		{name: "double dash", spec: "1-2-3", wantErr: true},
		{name: "unknown keyword", spec: "top1000", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePorts(tc.spec)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParsePorts(%q) = %v, want an error", tc.spec, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePorts(%q) returned error: %v", tc.spec, err)
			}
			if !slices.IsSorted(got) {
				t.Errorf("ParsePorts(%q) is not sorted", tc.spec)
			}
			if tc.want != nil {
				if !slices.Equal(got, tc.want) {
					t.Errorf("ParsePorts(%q) = %v, want %v", tc.spec, got, tc.want)
				}
				return
			}
			if len(got) != tc.wantLen {
				t.Errorf("ParsePorts(%q) returned %d ports, want %d", tc.spec, len(got), tc.wantLen)
			}
		})
	}
}

func TestTop100IsValid(t *testing.T) {
	if len(top100) != 100 {
		t.Fatalf("top100 has %d ports, want 100", len(top100))
	}
	if !slices.IsSorted(top100) {
		t.Error("top100 is not sorted")
	}
	if len(slices.Compact(slices.Clone(top100))) != 100 {
		t.Error("top100 has duplicates")
	}
	for _, p := range top100 {
		if p < MinPort || p > MaxPort {
			t.Errorf("top100 contains invalid port %d", p)
		}
	}
}
