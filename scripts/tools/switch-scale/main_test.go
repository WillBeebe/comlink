package main

import (
	"math"
	"testing"
)

func TestParseCPUSeconds(t *testing.T) {
	cases := []struct {
		raw  string
		want float64
	}{
		{"00:05.50", 5.5},
		{"01:02:03", 3723},
		{"2-00:01:00", 2*86400 + 60},
	}
	for _, tc := range cases {
		got, err := parseCPUSeconds(tc.raw)
		if err != nil || math.Abs(got-tc.want) > 1e-6 {
			t.Fatalf("parseCPUSeconds(%q) = %v, %v; want %v", tc.raw, got, err, tc.want)
		}
	}
}

func TestParseProcessTable(t *testing.T) {
	ps := `  100   1 100  1024 00:01.50
  101 100 100  2048 00:02.00
  102 101 100  4096 00:03.25
  200   1 200  9999 00:10.00
`
	samples := parseProcessTable(ps, 100)
	if len(samples) != 3 {
		t.Fatalf("expected 3 processes in tree, got %d (%+v)", len(samples), samples)
	}
	if _, hasUnrelated := samples[200]; hasUnrelated {
		t.Fatalf("unrelated PID 200 should not be included")
	}
	if samples[102].rssBytes != 4096*1024 {
		t.Fatalf("unexpected rss for pid 102: %d", samples[102].rssBytes)
	}
}

func TestParseCounts(t *testing.T) {
	got, err := parseCounts("4096,16384")
	if err != nil || len(got) != 2 || got[0] != 4096 || got[1] != 16384 {
		t.Fatalf("unexpected counts: %v err=%v", got, err)
	}
	if _, err := parseCounts("0,10"); err == nil {
		t.Fatalf("expected error on non-positive count")
	}
}
