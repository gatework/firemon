// Command firemon queries, designs and deploys firewall policy for
// Hillstone, PAN-OS and Alibaba Cloud Firewall.
package main

import (
	"os"

	"github.com/gatework/firemon/command"
)

func main() {
	os.Exit(command.Main(os.Args[1:]))
}
