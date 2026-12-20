package config

import "testing"

func TestLoadListenAddr(t *testing.T) {
	for _, tc := range []struct{ name, env, want string }{
		{"default when empty", "", ":8000"},
		{"override", "127.0.0.1:9000", "127.0.0.1:9000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LISTEN_ADDR", tc.env)
			if got := Load().ListenAddr; got != tc.want {
				t.Errorf("ListenAddr = %q, want %q", got, tc.want)
			}
		})
	}
}
