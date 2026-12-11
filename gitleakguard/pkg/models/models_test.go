package models

import "testing"

func TestRankOrdersMostSevereFirst(t *testing.T) {
	for i := 1; i < len(Severities); i++ {
		if Severities[i-1].Rank() >= Severities[i].Rank() {
			t.Fatalf("%s does not rank before %s", Severities[i-1], Severities[i])
		}
	}
	if Severity("bogus").Rank() != len(Severities) {
		t.Error("unknown severity should rank last")
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		in   string
		want Severity
	}{{"HIGH", High}, {" low ", Low}, {"Critical", Critical}}
	for _, tt := range tests {
		got, err := ParseSeverity(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ParseSeverity(%q) = %q, %v", tt.in, got, err)
		}
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("urgent accepted")
	}
}
