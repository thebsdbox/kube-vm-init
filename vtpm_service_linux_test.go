//go:build linux

package main

import "testing"

func TestVTPMConfigFromCmdline(t *testing.T) {
	tests := []struct {
		name    string
		args    map[string]string
		want    vtpmConfig
		wantErr bool
	}{
		{name: "absent", args: map[string]string{}},
		{name: "disabled", args: map[string]string{"ginit.vtpm": "0", "ginit.vtpm_state": "relative"}},
		{name: "persistent default", args: map[string]string{"ginit.vtpm": "1"}, want: vtpmConfig{enabled: true, state: defaultVTPMState}},
		{name: "persistent custom", args: map[string]string{"ginit.vtpm": "Yes", "ginit.vtpm_state": "/srv//tpm/"}, want: vtpmConfig{enabled: true, state: "/srv/tpm"}},
		{name: "ephemeral ignores state", args: map[string]string{"ginit.vtpm": "ephemeral", "ginit.vtpm_state": "/srv/tpm"}, want: vtpmConfig{enabled: true}},
		{name: "unknown mode", args: map[string]string{"ginit.vtpm": "maybe"}, wantErr: true},
		{name: "relative state", args: map[string]string{"ginit.vtpm": "1", "ginit.vtpm_state": "srv/tpm"}, wantErr: true},
		{name: "root state", args: map[string]string{"ginit.vtpm": "1", "ginit.vtpm_state": "/"}, wantErr: true},
		{name: "empty state", args: map[string]string{"ginit.vtpm": "1", "ginit.vtpm_state": ""}, wantErr: true},
		{name: "dot-dot state", args: map[string]string{"ginit.vtpm": "1", "ginit.vtpm_state": "/srv/../etc"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := vtpmConfigFromCmdline(tt.args)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}
