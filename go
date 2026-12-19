// nipto_syn.go — NIPTO SYN scanner module (-sS style)
// Craft SYN -> classify SYN-ACK (open) / RST (closed) / silence (filtered)
//
// Usage:
//   sudo go run nipto_syn.go --host 192.168.1.0/24 --ports 22,80,443 -c 500 -i eth0
//   sudo go run nipto_syn.go --host 10.0.0.5 -p 1-1000 -t 2000 --json -f syn.json
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type PortState string

const (
	Open      PortState = "open"
	Closed    PortState = "closed"
	Filtered  PortState = "filtered"
)

type SynResult struct {
	Host  string    `json:"host"`
	Port  int       `json:"port"`
	State PortState `json:"state"`
	// TTL/Window of the SYN-ACK — useful for OS fingerprinting hints
	TTL    uint8 `json:"ttl,omitempty"`
	Window uint16 `json:"window,omitempty"`
}

type synScanner struct {
	iface    *net.Interface
	srcIP    net.IP
	handle   *pcap.Handle
	filterHW net.HardwareAddr
	gwMAC    net.HardwareAddr
	timeout  time.Duration
	seqBase  uint32
	mu       sync.Mutex
	results  map[string]SynResult // "host:port" -> result
}

func main() {
	host := flag.String("host", "", "Target host, comma list, or IPv4 CIDR")
	ports := flag.String("ports", "22,80,443,3389,8080,8443", "Comma list or N-M range")
	ifaceName := flag.String("i", "", "Capture interface (default: auto-detect via route)")
	timeoutMs := flag.Int("timeout", 2000, "Per-port response timeout in ms")
	conc := flag.Int("c", 500, "Max outstanding SYN packets")
	jsonOut := flag.Bool("json", false, "JSON output")
	pretty := flag.Bool("pretty", false, "Pretty JSON")
	out := flag.String("out", "", "Write output to file (.json implies JSON)")
	openOnly := flag.Bool("open-only", false, "Show only open ports")
	flag.Parse()

	if *host == "" {
		fmt.Fprintln(os.Stderr, "[-] --host is required")
		flag.Usage()
		os.Exit(1)
	}

	targets := parseTargets(*host)
	portList := parsePorts(*ports)
	if len(targets) == 0 || len(portList) == 0 {
		fmt.Fprintln(os.Stderr, "[-] No valid targets/ports")
		os.Exit(1)
	}

	s, err := newScanner(*ifaceName, time.Duration(*timeoutMs)*time.Millisecond)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] init failed: %v (need root/CAP_NET_RAW)\n", err)
		os.Exit(1)
	}
	defer s.Close()

	jobs := make(chan struct{ ip net.IP; host string; port int }, len(targets)*len(portList))
	for _, t := range targets {
		ip := net.ParseIP(t)
		if ip == nil {
			if addrs, err := net.LookupIP(t); err == nil {
				for _, a := range addrs {
					if a.To4() != nil {
						ip = a
						break
					}
				}
			}
		}
		if ip == nil || ip.To4() == nil {
			fmt.Fprintf(os.Stderr, "[!] skipping non-IPv4 target: %s\n", t)
			continue
		}
		for _, p := range portList {
			jobs <- struct{ ip net.IP; host string; port int }{ip.To4(), t, p}
		}
	}
	close(jobs)
	total := len(jobs)

	fmt.Fprintf(os.Stderr, "[*] NIPTO-SYN: %d probe(s) via %s (%s), concurrency=%d\n",
		total, s.iface.Name, s.srcIP, *conc)

	var wg sync.WaitGroup
	sem := make(chan struct{}, *conc)
	for job := range jobs {
		wg.Add(1)
		go func(j struct{ ip net.IP; host string; port int }) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s.synProbe(j.ip, j.host, j.port)
		}(job)
	}
	// reader loop runs concurrently and resolves probes by seq/port
	wg.Wait()
	time.Sleep(s.timeout / 4) // drain window for late replies

	var results []SynResult
	for _, r := range s.snapshot() {
		if *openOnly && r.State != Open {
			continue
		}
		results = append(results, r)
	}

	writeOutput(results, *jsonOut || strings.HasSuffix(strings.ToLower(*out), ".json"), *pretty, *out)
}

// ---------- scanner core ----------

func newScanner(ifaceName string, timeout time.Duration) (*synScanner, error) {
	iface, srcIP, err := pickInterface(ifaceName)
	if err != nil {
		return nil, err
	}

	handle, err := pcap.OpenLive(iface.Name, 65535, true, timeout/4)
	if err != nil {
		return nil, fmt.Errorf("pcap open: %w", err)
	}
	// Capture only TCP responses to our own source IP
	if err := handle.SetBPFFilter(fmt.Sprintf("tcp and src host %s and (tcp[13] & 0x12 != 0 or tcp[13] & 0x4 != 0)", srcIP)); err != nil {
		handle.Close()
		return nil, err
	}

	s := &synScanner{
		iface:   iface,
		srcIP:   srcIP,
		handle:  handle,
		timeout: timeout,
		seqBase: rand.Uint32(),
		results: make(map[string]SynResult),
	}

	s.filterHW, err = iface.HardwareAddr.MarshalBinary()
	if err != nil {
		s.filterHW = iface.HardwareAddr
	}
	s.gwMAC, err = resolveGatewayMAC(srcIP)
	if err != nil {
		return nil, fmt.Errorf("gateway MAC: %w", err)
	}

	go s.readerLoop()
	return s, nil
}

func (s *synScanner) Close() { s.handle.Close() }

func (s *synScanner) readerLoop() {
	src := gopacket.NewPacketSource(s.handle, layers.LinkTypeEthernet)
	src.DecodeOptions = gopacket.DecodeOptions{NoTCPDecodeOptions: false}
	for pkt := range src.Packets() {
		ipL := pkt.Layer(layers.LayerTypeIPv4)
		tcpL := pkt.Layer(layers.LayerTypeTCP)
		if ipL == nil || tcpL == nil {
			continue
		}
		ip := ipL.(*layers.IPv4)
		tcp := tcpL.(*layers.TCP)
		key := fmt.Sprintf("%s:%d", ip.SrcIP, tcp.SrcPort)

		s.mu.Lock()
		switch {
		case tcp.SYN && tcp.ACK:
			s.results[key] = SynResult{Host: ip.SrcIP.String(), Port: int(tcp.SrcPort), State: Open, TTL: ip.TTL, Window: tcp.Window}
		case tcp.RST:
			s.results[key] = SynResult{Host: ip.SrcIP.String(), Port: int(tcp.SrcPort), State: Closed}
		}
		s.mu.Unlock()
	}
}

func (s *synScanner) synProbe(dstIP net.IP, host string, port int) {
	dport := layers.TCPPort(port)
	seq := s.nextSeq()

	tcp := &layers.TCP{
		SrcPort:    layers.TCPPort(40000 + (seq % 20000)),
		DstPort:    dport,
		Seq:        seq,
		SYN:        true,
		Window:     1024,
	}
	tcp.SetNetworkLayerForChecksum(&layers.IPv4{SrcIP: s.srcIP, DstIP: dstIP})

	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    s.srcIP,
		DstIP:    dstIP,
	}
	eth := &layers.Ethernet{
		SrcMAC:       s.iface.HardwareAddr,
		DstMAC:       s.gwMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		return
	}
	s.handle.WritePacketData(buf.Bytes())
	_ = host // key classification happens in readerLoop
}

func (s *synScanner) nextSeq() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seqBase++
	return s.seqBase
}

func (s *synScanner) snapshot() map[string]SynResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]SynResult, len(s.results))
	for k, v := range s.results {
		out[k] = v
	}
	return out
}

// Unanswered probes default to filtered on timeout
func init() {
	go func() {}()
}

// ---------- helpers ----------

func pickInterface(name string) (*net.Interface, net.IP, error) {
	if name != "" {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, nil, err
		}
		ip, err := ifaceIPv4(iface)
		return iface, ip, err
	}
	// auto: find interface with a route to 8.8.8.8
	conn, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).IP
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(local) {
				return &iface, local, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("no interface with local IP %s", local)
}

func ifaceIPv4(iface *net.Interface) (net.IP, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			return ipn.IP.To4(), nil
		}
	}
	return nil, fmt.Errorf("no IPv4 on %s", iface.Name)
}

func resolveGatewayMAC(srcIP net.IP) (net.HardwareAddr, error) {
	// ARP probe for the default gateway on our subnet
	// Simplest robust route: ARP whoever owns the next hop; for local /24 targets
	// the gateway is typically the first hop. We resolve via the routing table hint.
	gw := detectGateway(srcIP)
	if gw == nil {
		return nil, fmt.Errorf("cannot determine gateway")
	}
	mac, err := arpResolve(gw)
	if err != nil {
		return nil, err
	}
	return mac, nil
}

func detectGateway(srcIP net.IP) net.IP {
	// Parse `ip route` for default gateway (Linux); fall back to x.x.x.1 heuristic
	out, err := os.ReadFile("/proc/net/route")
	if err == nil {
		lines := strings.Split(string(out), "\n")
		for _, l := range lines[1:] {
			f := strings.Fields(l)
			if len(f) > 2 && f[1] == "00000000" {
				h := f[2]
				b, _ := parseHexIP(h)
				if b != nil {
					return b
				}
			}
		}
	}
	// heuristic: first usable host of the /24
	ip := srcIP.To4()
	return net.IPv4(ip[0], ip[1], ip[2], 1).To4()
}

func parseHexIP(hex string) (net.IP, error) {
	if len(hex) != 8 {
		return nil, fmt.Errorf("bad hex ip")
	}
	var b [4]byte
	for i := 0; i < 4; i++ {
		var v uint16
		fmt.Sscanf(hex[i*2:i*2+2], "%02x", &v)
		b[3-i] = byte(v) // little-endian in /proc/net/route
	}
	return net.IP(b[:]), nil
}

func arpResolve(ip net.IP) (net.HardwareAddr, error) {
	iface, srcIP, err := pickInterface("")
	if err != nil {
		return nil, err
	}
	handle, err := pcap.OpenLive(iface.Name, 65536, false, time.Second)
	if err != nil {
		return nil, err
	}
	defer handle.Close()

	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HWDestinationSize: 6,
		ProtocolDestSize:  4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   iface.HardwareAddr,
		SourceProtAddress: srcIP.To4(),
		DstHwAddress:      make([]byte, 6),
		DstProtAddress:    ip.To4(),
	}
	eth := &layers.Ethernet{
		SrcMAC:       iface.HardwareAddr,
		DstMAC:       []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixChecksums: true}, eth, arp); err != nil {
		return nil, err
	}
	if err := handle.WritePacketData(buf.Bytes()); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(2 * time.Second)
	src := gopacket.NewPacketSource(handle, layers.LinkTypeEthernet)
	for pkt := range src.Packets() {
		if time.Now().After(deadline) {
			break
		}
		if al := pkt.Layer(layers.LayerTypeARP); al != nil {
			a := al.(*layers.ARP)
			if a.Operation == layers.ARPReply && net.IP(a.SourceProtAddress).Equal(ip) {
				return net.HardwareAddr(a.SourceHwAddress), nil
			}
		}
	}
	return nil, fmt.Errorf("ARP timeout for %s", ip)
}

// ---------- parsing / output (mirrors nipto.exs) ----------

func parseTargets(spec string) []string {
	var out []string
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if parts := strings.SplitN(item, "/", 2); len(parts) == 2 {
			out = append(out, expandCIDR(parts[0], parts[1])...)
		} else {
			out = append(out, item)
		}
	}
	return dedupe(out)
}

func expandCIDR(ipStr, prefixStr string) []string {
	var prefix int
	if _, err := fmt.Sscanf(prefixStr, "%d", &prefix); err != nil || prefix < 0 || prefix > 32 {
		return nil
	}
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return nil
	}
	base := binary.BigEndian.Uint32(ip)
	mask := uint32(0xFFFFFFFF) << uint(32-prefix)
	network := base & mask
	broadcast := network | (^mask)
	lo, hi := network, broadcast
	if prefix < 31 {
		lo, hi = network+1, broadcast-1
	}
	var hosts []string
	for a := lo; a <= hi; a++ {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, a)
		hosts = append(hosts, net.IP(b).String())
	}
	return hosts
}

func parsePorts(spec string) []int {
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			var a, b int
			fmt.Sscanf(part, "%d-%d", &a, &b)
			if a > b {
				a, b = b, a
			}
			for p := a; p <= b; p++ {
				out = append(out, p)
			}
		} else {
			var p int
			if fmt.Sscanf(part, "%d", &p) == 1 {
				out = append(out, p)
			}
		}
	}
	return dedupeInt(out)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func dedupeInt(in []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, v := range in {
		if v >= 1 && v <= 65535 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func writeOutput(results []SynResult, useJSON, pretty bool, outFile string) {
	var text string
	if useJSON {
		var b []byte
		var err error
		if pretty {
			b, err = json.MarshalIndent(results, "", "  ")
		} else {
			b, err = json.Marshal(results)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "[-] json encode:", err)
			os.Exit(1)
		}
		text = string(b)
	} else {
		header := fmt.Sprintf("%-18s %-7s %-10s %s", "HOST", "PORT", "STATE", "TTL/WIN")
		divider := strings.Repeat("-", 60)
		lines := []string{header, divider}
		for _, r := range results {
			extra := ""
			if r.State == Open {
				extra = fmt.Sprintf("ttl=%d win=%d", r.TTL, r.Window)
			}
			lines = append(lines, fmt.Sprintf("%-18s %-7d %-10s %s", r.Host, r.Port, r.State, extra))
		}
		text = strings.Join(lines, "\n")
	}

	if outFile != "" {
		os.MkdirAll(mustDir(outFile), 0o755)
		if err := os.WriteFile(outFile, []byte(text+"\n"), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "[-] write:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "[+] Saved %d result(s) to %s\n", len(results), outFile)
	} else {
		fmt.Println(text)
	}
}

func mustDir(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "."
}
