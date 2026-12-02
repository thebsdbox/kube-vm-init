//go:build linux

package main

import "testing"

func TestShirudoModeFromCmdline(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    shirudoMode
		wantErr bool
	}{
		{"", "", false},
		{"init", "init", false},
		{"TRY", "try", false},
		{"yes", "", true},
	} {
		got, err := shirudoModeFromCmdline(map[string]string{"ginit.shirudo": tc.value})
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("ginit.shirudo=%q: got %q, %v", tc.value, got, err)
		}
	}
}
