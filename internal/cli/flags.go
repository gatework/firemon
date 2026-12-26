package cli

import (
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// trafficFlags describe the traffic in a direct deployment request.
type trafficFlags struct {
	src, dst, service, application string
	fromZone, toZone               string
	vr                             string
}

func (t *trafficFlags) register(cmd *cobra.Command) {
	f := cmd.Flags()
	bindFlowFlags(cmd, &t.src, &t.dst, &t.service)
	f.StringVar(&t.application, "application", "", "限制端口上的具体应用")
	f.StringVar(&t.fromZone, "from-zone", "", "入站安全区域，透明转发或路由无法定位时指定")
	f.StringVar(&t.toZone, "to-zone", "", "出站安全区域，透明转发或路由无法定位时指定")
	f.StringVar(&t.vr, "virtual-router", "", "虚拟路由器（默认使用厂商默认值）")
}

func bindFlowFlags(cmd *cobra.Command, src, dst, service *string) {
	f := cmd.Flags()
	f.StringVar(src, "src", "", "源 IP、网段或地址范围，多项用逗号分隔")
	f.StringVar(dst, "dst", "", "目的地址，多项用逗号分隔")
	f.StringVar(service, "service", "", "目的服务，如 3306、tcp/22,udp/53，裸端口按 TCP")
}

// Keep previously published script options working without listing a second spelling.
func outputFlagName(_ *pflag.FlagSet, name string) pflag.NormalizedName {
	if name == "out" {
		name = "output"
	}
	return pflag.NormalizedName(name)
}

func migrateFlagName(flags *pflag.FlagSet, name string) pflag.NormalizedName {
	if name == "init-mapping" {
		name = "template"
	}
	return outputFlagName(flags, name)
}
