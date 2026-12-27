package intake_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/traffic"
)

func book() firemon.ServiceBook {
	b, _ := firemon.ParseServiceBook([]byte(`{"HTTPS":["tcp/443"],"SSH":["tcp/22"],"DNS":["tcp/53","udp/53"]}`))
	return b
}

func codes(notes []intake.Note) []intake.Code {
	var out []intake.Code
	for _, n := range notes {
		out = append(out, n.Code)
	}
	return out
}

func TestParse_Addresses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in, want string
		code           intake.Code
	}{
		{"mixed separators", "10.0.0.1，10.0.0.2、10.0.0.3; 10.0.0.4\n10.0.0.5", "10.0.0.1-10.0.0.5", intake.CodeUnset},
		{"host bits cleared", "10.1.1.9/24", "10.1.1.0/24", intake.CodeMasked},
		{"address and mask", "10.2.0.0 255.255.0.0", "10.2.0.0/16", intake.CodeMask},
		{"slash mask", "10.3.0.0/255.255.255.0", "10.3.0.0/24", intake.CodeUnset},
		{"short range", "10.1.1.1-9", "10.1.1.1-10.1.1.9", intake.CodeShortRange},
		{"tilde range", "10.1.1.1~10.1.1.3", "10.1.1.1-10.1.1.3", intake.CodeUnset},
		{"wildcard", "10.4.*.*", "10.4.0.0/16", intake.CodeWildcard},
		{"duplicates", "10.0.0.0/8, 10.1.1.1", "10.0.0.0/8", intake.CodeDuplicate},
		{"ipv6", "2001:db8::1", "2001:db8::1", intake.CodeUnset},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req, err := intake.Parse(tt.in, "any", "any", intake.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if req.Src.String() != tt.want {
				t.Fatalf("got %s, want %s", req.Src, tt.want)
			}
			if tt.code != intake.CodeUnset && !slices.Contains(codes(req.Notes), tt.code) {
				t.Fatalf("notes %v lack %s", req.Notes, tt.code)
			}
		})
	}
}

func TestParse_Services(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in, want string
	}{
		{"bare port is tcp", "443", "tcp/443"},
		{"protocol numbers are bare ports", "17,443", "tcp/17,tcp/443"},
		{"port six is a port", "6 443", "tcp/6,tcp/443"},
		{"numeric inherited ports", "udp/53,132,443", "udp/53,udp/132,udp/443"},
		{"whole protocol", "tcp", "tcp"},
		{"protocol and port", "tcp 80, udp:53", "tcp/80,udp/53"},
		{"port then protocol", "8080/tcp", "tcp/8080"},
		{"inherited protocol", "udp/53,54", "udp/53-54"},
		{"range", "tcp/8000-8010", "tcp/8000-8010"},
		{"source and destination ranges", "tcp/443<-3010-3020, udp 53<-4010", "tcp/443<-3010-3020,udp/53<-4010"},
		{"names ignore case", "https,ssh", "tcp/22,tcp/443"},
		{"ping", "ping", "icmp/8"},
		{"protocol number", "proto/89", "89"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req, err := intake.Parse("any", "any", tt.in, intake.Options{Services: book()})
			if err != nil {
				t.Fatal(err)
			}
			if req.Service.String() != tt.want {
				t.Fatalf("got %s, want %s (notes %v)", req.Service, tt.want, req.Notes)
			}
		})
	}
}

func TestParse_IncompleteService(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"tcp/", "tcp/ 443", "tcp: 443", "udp/53,tcp/", "tcp,443", "udp；53", "icmp/", "6/"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			if _, err := intake.ParseService(service); !errors.Is(err, intake.ErrInvalidItem) {
				t.Errorf("filter %q accepted: %v", service, err)
			}
			if _, err := intake.Parse("any", "any", service, intake.Options{}); !errors.Is(err, intake.ErrInvalidItem) {
				t.Errorf("request %q accepted: %v", service, err)
			}
		})
	}
}

func TestParse_AmbiguousServiceName(t *testing.T) {
	t.Parallel()
	b, err := firemon.ParseServiceBook([]byte(`{"SSH":["tcp/22"],"ssh":["tcp/2222"],"PING":["icmp/0"]}`))
	if err != nil {
		t.Fatal(err)
	}
	opts := intake.Options{Services: b, IsApplication: func(string) bool { return true }}
	in, err := intake.Parse("any", "any", "tcp/443,SSH", opts)
	if !errors.Is(err, intake.ErrAmbiguousService) || !errors.Is(err, intake.ErrInvalidItem) ||
		!slices.Contains(codes(in.Notes), intake.CodeAmbiguousService) || len(in.Applications) != 0 {
		t.Fatalf("ambiguous name in a mixed request: %+v, %v", in, err)
	}
	in, err = intake.Parse("any", "any", "ping", opts)
	if err != nil || in.Service.String() != "icmp/0" {
		t.Fatalf("device's PING = %s, %v", in.Service, err)
	}
}

func TestParse_DomainsAndApplications(t *testing.T) {
	t.Parallel()
	isApp := func(n string) bool { return n == "ms-rdp" || n == "ssh" }
	req, err := intake.Parse("10.0.0.1", "Account.Example.ORG., *.example.com", "app:ssh, ms-rdp", intake.Options{IsApplication: isApp})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(req.DstDomains, []string{"*.example.com", "account.example.org"}) || !req.Dst.IsEmpty() {
		t.Fatalf("domains %v dst %s", req.DstDomains, req.Dst)
	}
	if !slices.Equal(req.Applications, []string{"ms-rdp", "ssh"}) || !req.Service.IsAny() {
		t.Fatalf("apps %v service %s", req.Applications, req.Service)
	}
}

// TestParse_UnknownApplicationFails: an application no book knows is not
// guessed at; the request fails rather than being answered for the rest.
func TestParse_UnknownApplicationFails(t *testing.T) {
	t.Parallel()
	isApp := func(n string) bool { return n == "ssh" }
	req, err := intake.Parse("10.0.0.1", "10.0.0.2", "tcp/443, app:nosuchapp", intake.Options{IsApplication: isApp})
	if !errors.Is(err, intake.ErrInvalidItem) || !slices.Contains(codes(req.Notes), intake.CodeUnknownApplication) {
		t.Fatalf("err %v notes %v", err, req.Notes)
	}
	if _, err := intake.Parse("10.0.0.1", "10.0.0.2", "tcp/443, 10.0.0.1.1", intake.Options{}); !errors.Is(err, intake.ErrInvalidItem) {
		t.Fatalf("an unreadable item fails the request: %v", err)
	}
}

func TestParse_PortZeroFails(t *testing.T) {
	t.Parallel()
	for _, svc := range []string{"tcp/0", "0", "udp 0"} {
		if _, err := intake.Parse("10.0.0.1", "10.0.0.2", svc, intake.Options{}); !errors.Is(err, intake.ErrInvalidItem) {
			t.Errorf("%s: err %v", svc, err)
		}
	}
	if _, err := intake.Parse("10.0.0.1", "10.0.0.2", "tcp/0-65535", intake.Options{}); err != nil {
		t.Fatalf("every port: %v", err)
	}
}

func TestParse_FamilyMismatchFails(t *testing.T) {
	t.Parallel()
	if _, err := intake.Parse("10.0.0.1", "2001:db8::1", "tcp/443", intake.Options{}); !errors.Is(err, intake.ErrFamilyMismatch) {
		t.Fatalf("err %v", err)
	}
	if _, err := intake.Parse("10.0.0.1, 2001:db8::2", "2001:db8::1", "tcp/443", intake.Options{}); err != nil {
		t.Fatalf("one family in common is a request: %v", err)
	}
}

func TestParse_SkipsInvalidAndFailsOnEmpty(t *testing.T) {
	t.Parallel()
	req, err := intake.Parse("10.0.0.1, 999.1.1.1, www.example.com", "bogus!", "tcp/99999", intake.Options{})
	if !errors.Is(err, intake.ErrNoDestination) || !errors.Is(err, intake.ErrNoService) || errors.Is(err, intake.ErrNoSource) {
		t.Fatalf("err %v", err)
	}
	if req.Src.String() != "10.0.0.1" || !slices.Contains(codes(req.Notes), intake.CodeUnsupported) {
		t.Fatalf("source domains are not usable: %v", req.Notes)
	}
}

func TestParse_ScopedAddressFailsTheRequest(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"fe80::1%en0", "::ffff:192.0.2.1%en0", "fe80::1-fe80::2%en0"} {
		req, err := intake.Parse("any", "192.0.2.2, "+input, "tcp/443", intake.Options{})
		if !errors.Is(err, intake.ErrInvalidItem) || !slices.Contains(codes(req.Notes), intake.CodeInvalid) {
			t.Fatalf("destination %q: %v, notes %v", input, err, req.Notes)
		}
		if req.Dst.String() != "192.0.2.2" || len(req.DstDomains) != 0 {
			t.Fatalf("accepted %q as %s or %v", input, req.Dst, req.DstDomains)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("any", "any", "tcp/ 443")
	f.Add("any", "any", "17,443")
	f.Add("10.0.0.1-9，10.1.*.*", "a.example.com 10.2.0.0 255.255.0.0", "tcp 80, 443/udp, https")
	f.Fuzz(func(t *testing.T, src, dst, svc string) {
		req, _ := intake.Parse(src, dst, svc, intake.Options{Services: book()})
		for _, n := range req.Notes {
			if n.Input == "" {
				t.Fatalf("note without input: %+v", n)
			}
		}
		if !req.Src.IsEmpty() && !traffic.AnyAddress().ContainsSet(req.Src) {
			t.Fatal("source outside the address space")
		}
	})
}

func TestParse_FullWidthAndNetworkHost(t *testing.T) {
	t.Parallel()
	req, err := intake.Parse("１９２．０．２．５", "10.1.1.0／24，10.2.2.0", "ｔｃｐ／２２", intake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if req.Src.String() != "192.0.2.5" || req.Dst.String() != "10.1.1.0/24,10.2.2.0" || req.Service.String() != "tcp/22" {
		t.Fatalf("src %s dst %s service %s", req.Src, req.Dst, req.Service)
	}
	codes := map[intake.Code]int{}
	for _, n := range req.Notes {
		codes[n.Code]++
	}
	if codes[intake.CodeFullWidth] != 3 || codes[intake.CodeNetworkHost] != 1 {
		t.Fatalf("notes %v", req.Notes)
	}
	if len(req.SrcItems) != 1 || len(req.DstItems) != 2 {
		t.Fatalf("items %v %v", req.SrcItems, req.DstItems)
	}
}

func TestServiceTargets(t *testing.T) {
	parse := func(s, app string) (intake.Request, error) {
		return intake.Parse("192.0.2.1", "198.51.100.1", s, intake.Options{Application: app})
	}
	mixed, err := parse("443,app:ssh,app:ssh", "")
	if err != nil || len(mixed.Targets) != 2 || mixed.Targets[0].Service.String() != "tcp/443" || mixed.Targets[0].Application != "" || !mixed.Targets[1].Service.IsAny() || mixed.Targets[1].Application != "ssh" {
		t.Fatalf("independent targets: %+v %v", mixed.Targets, err)
	}
	if _, err := mixed.SingleScope(); !errors.Is(err, intake.ErrInvalidItem) {
		t.Fatal("flattened a union into one scope")
	}
	constrained, err := parse("443", "SSH")
	if err != nil || len(constrained.Targets) != 1 || constrained.Targets[0].Application != "ssh" || constrained.Targets[0].Service.String() != "tcp/443" {
		t.Fatalf("constrained target: %+v %v", constrained.Targets, err)
	}
	if _, err := parse("443,app:ssh", "ssh"); !errors.Is(err, intake.ErrInvalidItem) {
		t.Fatal("ambiguous application accepted")
	}
	if _, err := intake.ParseService("443,app:ssh"); !errors.Is(err, intake.ErrInvalidItem) {
		t.Fatal("filter discarded application")
	}
	for input, expected := range map[string]string{"icmp,443": "tcp/443,icmp", "udp/53,54": "udp/53-54", "sctp/50,51": "sctp/50-51"} {
		got, err := intake.ParseService(input)
		want, parseErr := traffic.ParseServiceSet(expected)
		if err != nil || parseErr != nil || !got.Equal(want) {
			t.Errorf("%s = %v, %v, want %s (%v)", input, got, err, want, parseErr)
		}
	}
}

func TestAddressMaskStaysWithinOneListItem(t *testing.T) {
	t.Parallel()
	for _, sep := range []string{",", "，", ";", "；", "、", "|", "\r", "\n"} {
		for _, mask := range []string{"0.0.0.0", "255.255.255.0", "255.255.255.255"} {
			list := "192.0.2.1" + sep + " " + mask
			got, err := intake.Parse(list, list, "443", intake.Options{})
			if err != nil {
				t.Fatal(err)
			}
			want, err := traffic.ParseAddressSet("192.0.2.1," + mask)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Src.Equal(want) || !got.Dst.Equal(want) || len(got.SrcItems) != 2 || len(got.DstItems) != 2 ||
				slices.Contains(codes(got.Notes), intake.CodeMask) {
				t.Fatalf("%q merged across a separator: %s -> %s, notes %v", list, got.Src, got.Dst, got.Notes)
			}
		}
	}
	got, err := intake.Parse("192.0.2.0\t255.255.255.0,198.51.100.0 255.255.255.0", "any", "443", intake.Options{})
	if err != nil || got.Src.String() != "192.0.2.0/24,198.51.100.0/24" {
		t.Fatalf("dotted masks within list items: %s, %v", got.Src, err)
	}
}

func TestIPv6RejectsDottedMask(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"2001:db8::/255.255.255.0", "2001:db8::1/0.0.0.0"} {
		got, err := intake.Parse(input, input, "443", intake.Options{})
		if !errors.Is(err, intake.ErrInvalidItem) || !got.Src.IsEmpty() || !got.Dst.IsEmpty() {
			t.Errorf("mixed address families %q became %s -> %s, %v", input, got.Src, got.Dst, err)
		}
	}
}
