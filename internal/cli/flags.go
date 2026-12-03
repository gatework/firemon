package cli

import "github.com/spf13/cobra"

// trafficFlags describe the traffic in a direct deployment request.
type trafficFlags struct {
	src, dst, service string
	fromZone, toZone  string
	vr                string
}

func (t *trafficFlags) register(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&t.src, "src", "", "源地址：10.0.0.1、10.0.0.0/24、10.0.0.1-10.0.0.9、any，逗号分隔")
	f.StringVar(&t.dst, "dst", "", "目的地址，写法同 --src")
	f.StringVar(&t.service, "service", "", "服务：tcp/443、udp/53、tcp/8000-8010、icmp、any，逗号分隔")
	f.StringVar(&t.fromZone, "from-zone", "", "入站安全区域，透明转发或路由无法定位时指定")
	f.StringVar(&t.toZone, "to-zone", "", "出站安全区域，透明转发或路由无法定位时指定")
	f.StringVar(&t.vr, "virtual-router", "", "虚拟路由器（默认使用厂商默认值）")
}
