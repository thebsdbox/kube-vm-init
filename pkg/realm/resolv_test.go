package realm

import "testing"

func TestRenderResolvConf(t *testing.T) {
	for _, tc := range []struct {
		name        string
		nameservers []string
		search      []string
		want        string
	}{
		{name: "legacy single", nameservers: []string{"1.1.1.1"}, want: "nameserver 1.1.1.1\n"},
		{name: "search and servers", nameservers: []string{"10.0.0.2", " ", "fd00::53"}, search: []string{"corp.example", ""}, want: "search corp.example\nnameserver 10.0.0.2\nnameserver fd00::53\n"},
		{name: "empty", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RenderResolvConf(tc.nameservers, tc.search); got != tc.want {
				t.Fatalf("RenderResolvConf() = %q, want %q", got, tc.want)
			}
		})
	}
}
