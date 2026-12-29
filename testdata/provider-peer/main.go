// Command provider-peer simulates a firewall, switch, router or BDDS cache node.
// It binds only to an ephemeral loopback port. No client input is executed.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

type peer struct {
	mu          sync.Mutex
	dir         string
	platform    string
	description string
	running     []string
}

func main() {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if c.User() == "fixture" && string(password) == "fixture" {
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected test credential")
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	p := &peer{dir: os.Args[1]}
	p.write("known_hosts", fmt.Sprintf("[127.0.0.1]:%d %s", port, ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if len(os.Args) == 3 && (os.Args[2] == "nxos" || os.Args[2] == "juniper") {
		p.platform = os.Args[2]
	} else if len(os.Args) == 3 {
		b, err := os.ReadFile(os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		p.running = strings.Split(strings.TrimSuffix(strings.TrimSpace(string(b)), "\nend"), "\n")
	}
	fmt.Println(port)
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go p.serve(conn, cfg)
	}
}

func (p *peer) write(name, value string) {
	if err := os.WriteFile(filepath.Join(p.dir, name), []byte(value), 0600); err != nil {
		log.Fatal(err)
	}
}

func (p *peer) record(line string) {
	f, err := os.OpenFile(filepath.Join(p.dir, "commands"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	if _, err := fmt.Fprintln(f, line); err != nil {
		log.Fatal(err)
	}
}

func (p *peer) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	client, channels, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer client.Close()
	go ssh.DiscardRequests(requests)
	c, ok := <-channels
	if !ok {
		return
	}
	ch, reqs, err := c.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for r := range reqs {
		if err := r.Reply(true, nil); err != nil {
			return
		}
		if r.Type == "shell" {
			break
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.record("connected")
	if p.platform != "" {
		p.network(ch)
		return
	}
	if len(p.running) == 0 {
		p.cache(ch)
		return
	}
	p.firewall(ch)
}

var nonce = regexp.MustCompile(`BAMCLI ([a-f0-9]{32})`)

func (p *peer) cache(ch ssh.Channel) {
	scanner := bufio.NewScanner(ch)
	for scanner.Scan() {
		line := scanner.Text()
		m := nonce.FindStringSubmatch(line)
		if len(m) != 2 {
			return
		}
		tag := "BAMCLI:" + m[1]
		fmt.Fprintf(ch, "%s\r\n%s:BEGIN\r\n", line, tag)
		switch {
		case strings.Contains(line, "/usr/local/bluecat/diagnoseHA.sh"):
			p.record("check HA")
			fmt.Fprintf(ch, "xha state: active\r\n%s:EXIT:0\r\n", tag)
		case strings.Contains(line, "rndc flushname app.example.test."):
			p.record("flush app.example.test.")
			status := 0
			if _, err := os.Stat(filepath.Join(p.dir, "reject")); err == nil {
				status = 1
			}
			fmt.Fprintf(ch, "%s:EXIT:%d\r\n", tag, status)
		default:
			return
		}
	}
}

func (p *peer) firewall(ch ssh.Channel) {
	mode := ""
	fmt.Fprint(ch, "\r\nlab-fw1#")
	scanner := bufio.NewScanner(ch)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		p.record(line)
		fmt.Fprint(ch, line+"\r\n")
		switch line {
		case "exit":
			if mode == "" {
				return
			}
			if mode == "(config)" {
				mode = ""
				break
			}
			p.running = append(p.running, "exit")
			mode = "(config)"
		case "terminal length 0", "":
		case "show configuration running":
			fmt.Fprint(ch, strings.Join(p.running, "\r\n")+"\r\nend\r\n")
		case "show version":
			fmt.Fprint(ch, "Hillstone Networks StoneOS Version 5.5R10\r\n")
		case "show policy":
			fmt.Fprint(ch, "rule id 1 hit count 37\r\nrule id 2 hit count 9\r\n")
		case "configure":
			mode = "(config)"
		case "end":
			mode = ""
		case "save all":
			p.write("saved", strings.Join(p.running, "\n")+"\nend\n")
			fmt.Fprint(ch, "Saving configuration is finished.\r\n")
		default:
			if mode == "" {
				fmt.Fprint(ch, "Invalid command\r\n")
				break
			}
			if mode == "(config)" {
				if _, err := os.Stat(filepath.Join(p.dir, "reject")); err == nil {
					fmt.Fprint(ch, "Error: simulated rejection\r\n")
					break
				}
				mode = "(config-entry)"
			}
			p.running = append(p.running, line)
		}
		fmt.Fprintf(ch, "lab-fw1%s#", mode)
	}
}
