package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

func (p *peer) config() string {
	text := "version 9.3(10)\nhostname SIM-LEAF\ninterface Ethernet1/1\n"
	if p.description != "" {
		text += "  " + p.description + "\n"
	}
	return text + "!\nend\n"
}

func (p *peer) network(ch ssh.Channel) {
	mode := ""
	prompt := func() {
		if p.platform == "juniper" {
			fmt.Fprint(ch, "fixture@SIM-JUN>")
			return
		}
		fmt.Fprintf(ch, "SIM-LEAF%s#", mode)
	}
	fmt.Fprint(ch, "\r\n")
	prompt()
	scanner := bufio.NewScanner(ch)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		p.record(line)
		fmt.Fprint(ch, line+"\r\n")
		if line == "exit" && mode == "" {
			return
		}
		_, reject := os.Stat(filepath.Join(p.dir, "reject"))
		switch {
		case line == "", line == "terminal length 0", line == "terminal width 511", line == "set cli screen-length 0", line == "set cli screen-width 0":
		case strings.HasPrefix(line, "show configuration | save ") && p.platform == "juniper":
			dest := strings.TrimPrefix(line, "show configuration | save ")
			if reject == nil {
				dest += ".wrong"
			} else {
				p.write("remote", dest)
			}
			fmt.Fprintf(ch, "Wrote 4 lines of output to '%s'\r\n", dest)
		case line == "show version":
			fmt.Fprint(ch, "Cisco Nexus Operating System (NX-OS) Software\r\n")
		case line == "show running-config":
			p.write("observed", p.config())
			fmt.Fprint(ch, strings.ReplaceAll(p.config(), "\n", "\r\n"))
		case line == "show cdp neighbors detail":
			fmt.Fprint(ch, "Device ID: peer\r\nInterface: Eth1/1, Port ID (outgoing port): Eth1/2\r\n")
		case line == "show lldp neighbors detail":
			fmt.Fprint(ch, "Total entries displayed: 0\r\n")
		case line == "configure terminal":
			mode = "(config)"
		case mode == "(config)" && (line == "interface Ethernet1/1" || line == "interface Eth1/1"):
			mode = "(config-if)"
		case strings.HasPrefix(line, "description ") && mode == "(config-if)":
			if reject == nil {
				fmt.Fprint(ch, "% Invalid input detected at '^' marker.\r\n")
				break
			}
			p.description = line
		case line == "exit" && mode == "(config-if)":
			mode = "(config)"
		case line == "end", line == "exit":
			mode = ""
		case line == "copy running-config startup-config":
			p.write("saved", p.config())
			fmt.Fprint(ch, "Copy complete.\r\n")
		case strings.HasPrefix(line, "copy running-config tftp://127.0.0.1/"):
			file := filepath.Base(strings.Fields(line)[2])
			if reject == nil || !strings.HasSuffix(file, ".cfg") {
				fmt.Fprint(ch, "Error: transfer rejected\r\n")
				break
			}
			p.write(filepath.Join("tftp", file), p.config())
			fmt.Fprint(ch, "Copy complete.\r\n")
		default:
			fmt.Fprint(ch, "% Invalid input detected at '^' marker.\r\n")
		}
		prompt()
	}
}
