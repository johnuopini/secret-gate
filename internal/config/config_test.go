package config

import (
	"slices"
	"testing"
	"time"
)

func TestLoad_SessionTTLs(t *testing.T) {
	cases := []struct {
		name string
		env  string
		set  bool
		want []time.Duration
	}{
		{name: "defaults to eight hours, a day and a week", want: []time.Duration{8 * time.Hour, 24 * time.Hour, 168 * time.Hour}},
		{name: "reads one duration", env: "30m", set: true, want: []time.Duration{30 * time.Minute}},
		{name: "reads a list", env: "8h,24h", set: true, want: []time.Duration{8 * time.Hour, 24 * time.Hour}},
		{name: "ignores spaces around entries", env: " 8h , 24h ", set: true, want: []time.Duration{8 * time.Hour, 24 * time.Hour}},
		{name: "lists the lengths shortest first", env: "168h,8h", set: true, want: []time.Duration{8 * time.Hour, 168 * time.Hour}},
		{name: "zero turns the window off", env: "0", set: true, want: nil},
		{name: "a negative value turns the window off", env: "-1h", set: true, want: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set {
				t.Setenv("SESSION_TTL", tc.env)
			}

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !slices.Equal(cfg.SessionTTLs, tc.want) {
				t.Errorf("SessionTTLs = %v, want %v", cfg.SessionTTLs, tc.want)
			}
		})
	}
}

func TestLoad_RejectsAnUnusableSessionTTL(t *testing.T) {
	// Falling back to the default here would open a window for someone who
	// tried to switch it off with a value like "off", or offer lengths they
	// did not ask for.
	cases := map[string]string{
		"not a duration":           "off",
		"one entry unreadable":     "8h,1d",
		"an empty entry":           "8h,,24h",
		"zero inside a list":       "0,8h",
		"a negative inside a list": "8h,-1h",
		"a length twice":           "8h,8h",
		"more than fit on a row":   "1h,2h,4h,8h,24h",
	}

	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SESSION_TTL", value)

			if _, err := Load(); err == nil {
				t.Fatalf("Load accepted SESSION_TTL=%q", value)
			}
		})
	}
}
