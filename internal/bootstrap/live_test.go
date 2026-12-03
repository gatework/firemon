package bootstrap

import (
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
)

func TestConfigureLiveSSH(t *testing.T) {
	t.Setenv("EXPECT_RECORD", "invalid-process-value")
	env := map[string]string{"EXPECT_RECORD": "off", "NC_DEVICE_USERNAME": "default", "NC_PALO_ALTO_USERNAME": "platform", "NC_DEVICE_PASSWORD": "generic", "FIREMON_PASSWORD": "legacy", "NC_PALO_ALTO_ENABLE_PASSWORD": "enable"}
	for _, user := range []string{"", "flag"} {
		s := netconnector.SSHConfig{Host: "192.0.2.1", Username: user}
		err := ConfigureLiveSSH(&s, firemon.VendorPaloAlto, func(k string) string { return env[k] }, env)
		if err != nil {
			t.Fatal(err)
		}
		want := user
		if want == "" {
			want = "platform"
		}
		if s.Username != want || s.Password != "legacy" || s.EnablePassword != "enable" || s.Recorder.Enabled() {
			t.Fatal("incorrect live SSH options")
		}
	}
}
