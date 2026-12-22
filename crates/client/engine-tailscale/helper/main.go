// sumunjang-tailscale은 mesh-agent가 띄우는 Tailscale 보조 프로그램이다.
//
// tsnet으로 tailnet에 붙되, OS 어댑터·경로·DNS는 건드리지 않는다. 패킷은 표준 입출력으로 agent와 주고받고,
// agent가 자기 규칙표와 어댑터로 나른다. 상태(로그인 링크, 주소, 받을 대역)도 같은 길로 알린다.
//
// 틀(frame): [종류 1바이트][길이 4바이트 big-endian][내용]
//
//	종류 1: IP 패킷(양방향)
//	종류 2: JSON. 보조 프로그램 → agent는 상태, agent → 보조 프로그램은 명령({"cmd":"login"|"logout"}).
//	        --auth-key-stdin이면 첫 틀이 {"cmd":"auth_key","key":"…"}이다(사전 인증 키. 저장하지도 기록하지도 않는다)
//
// 표준 입력이 닫히면(agent가 끝나거나 끊으면) 정리하고 끝난다. 기록은 표준 오류로 낸다.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	kindPacket = 1
	kindJSON   = 2
	maxFrame   = 64 * 1024
)

// Status는 agent에 알리는 상태다. 비밀(노드 키 등)은 담지 않는다.
type Status struct {
	Phase     string   `json:"phase"` // starting | needs_login | connecting | running | stopped
	AuthURL   string   `json:"auth_url,omitempty"`
	Self      string   `json:"self,omitempty"` // tailnet 안 이름(예: ts-mac.tail1234.ts.net)
	Addresses []string `json:"addresses,omitempty"`
	Routes    []string `json:"routes,omitempty"` // 이 tailnet으로 보낼 대역(피어 주소 /32 + 서브넷 경로)
	Peers     []Peer   `json:"peers,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type Peer struct {
	Name    string   `json:"name"`
	Address string   `json:"address,omitempty"`
	Online  bool     `json:"online"`
	Routes  []string `json:"routes,omitempty"`
}

type command struct {
	Cmd string `json:"cmd"`
	Key string `json:"key,omitempty"`
}

// out은 표준 출력에 틀을 쓴다. 패킷과 상태가 섞여도 틀이 깨지지 않게 잠근다.
type out struct {
	mu sync.Mutex
	w  *bufio.Writer
}

func (o *out) frame(kind byte, payload []byte) error {
	if len(payload) > maxFrame {
		return fmt.Errorf("틀이 너무 큽니다: %d", len(payload))
	}
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, err := o.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := o.w.Write(payload); err != nil {
		return err
	}
	return o.w.Flush()
}

func (o *out) status(s Status) {
	b, _ := json.Marshal(s)
	if err := o.frame(kindJSON, b); err != nil {
		log.Printf("상태를 보내지 못했습니다: %v", err)
	}
}

func readFrame(r *bufio.Reader, buf []byte) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxFrame {
		return 0, nil, fmt.Errorf("틀이 너무 큽니다: %d", n)
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, nil, err
	}
	return hdr[0], buf[:n], nil
}

// readAuthKey는 첫 틀에서 사전 인증 키를 읽는다. 뒤이은 틀을 잃지 않게 같은 r을 계속 써야 한다.
func readAuthKey(r *bufio.Reader, buf []byte) (string, error) {
	kind, payload, err := readFrame(r, buf)
	if err != nil {
		return "", err
	}
	var c command
	if kind != kindJSON || json.Unmarshal(payload, &c) != nil || c.Cmd != "auth_key" || c.Key == "" {
		return "", errors.New("첫 틀이 인증 키가 아닙니다")
	}
	return c.Key, nil
}

func main() {
	stateDir := flag.String("state-dir", "", "tsnet 상태 폴더(노드 키가 들어간다)")
	hostname := flag.String("hostname", "", "tailnet에 보일 이름")
	controlURL := flag.String("control-url", "", "제어 서버 주소(비우면 Tailscale)")
	acceptRoutes := flag.Bool("accept-routes", true, "다른 기기가 알린 서브넷 경로를 쓴다")
	authKeyStdin := flag.Bool("auth-key-stdin", false, "표준 입력의 첫 틀로 사전 인증 키를 받는다")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("sumunjang-tailscale: ")
	if *stateDir == "" || strings.TrimSpace(*hostname) == "" {
		log.Fatal("--state-dir와 --hostname이 필요합니다")
	}
	if *controlURL != "" && !strings.HasPrefix(*controlURL, "https://") && !strings.HasPrefix(*controlURL, "http://") {
		log.Fatalf("--control-url은 http(s) 주소여야 합니다: %q", *controlURL)
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		log.Fatalf("상태 폴더를 만들지 못했습니다: %v", err)
	}
	// 상태를 고르는 동안 이 프로그램의 ~/.config 같은 곳을 쓰지 않게 한다.
	os.Setenv("TS_LOGS_DIR", *stateDir)

	o := &out{w: bufio.NewWriterSize(os.Stdout, maxFrame+5)}
	dev := newPipeTun(o)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	in := bufio.NewReaderSize(os.Stdin, maxFrame+5)
	inBuf := make([]byte, maxFrame)
	var authKey string
	if *authKeyStdin {
		k, err := readAuthKey(in, inBuf)
		if err != nil {
			log.Fatalf("인증 키를 받지 못했습니다: %v", err)
		}
		authKey = k
	}

	s := &tsnet.Server{
		Dir:        *stateDir,
		Hostname:   *hostname,
		ControlURL: *controlURL,
		AuthKey:    authKey,
		Tun:        dev,
		UserLogf:   func(format string, a ...any) { log.Printf(format, a...) },
		Logf:       func(string, ...any) {},
	}
	if os.Getenv("SUMUNJANG_TS_DEBUG") != "" {
		s.Logf = func(format string, a ...any) { log.Printf("tsnet: "+format, a...) }
	}
	o.status(Status{Phase: "starting"})
	if err := s.Start(); err != nil {
		o.status(Status{Phase: "stopped", Error: err.Error()})
		log.Fatalf("tsnet을 시작하지 못했습니다: %v", err)
	}
	defer s.Close()
	lc, err := s.LocalClient()
	if err != nil {
		log.Fatalf("tsnet 로컬 클라이언트: %v", err)
	}
	// tsnet은 플랫폼 기본값으로 시작하는데, 서브넷 경로는 Windows에서만 받는다. 받을 대역에 넣은 경로로 보낸 것을
	// 노드가 버리지 않게 명시한다.
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: *acceptRoutes}, RouteAllSet: true}); err != nil {
		log.Fatalf("서브넷 경로 받기 설정: %v", err)
	}

	cmds := make(chan command, 4)
	// 표준 입력: 패킷은 tsnet으로, 명령은 cmds로. 닫히면 끝낸다.
	go func() {
		defer cancel()
		for {
			kind, payload, err := readFrame(in, inBuf)
			if err != nil {
				if !errors.Is(err, io.EOF) {
					log.Printf("표준 입력을 읽지 못했습니다: %v", err)
				}
				return
			}
			switch kind {
			case kindPacket:
				dev.inject(payload)
			case kindJSON:
				var c command
				if json.Unmarshal(payload, &c) == nil {
					select {
					case cmds <- c:
					default:
					}
				}
			}
		}
	}()

	watch(ctx, lc, *acceptRoutes, authKey != "", o, cmds)
	o.status(Status{Phase: "stopped"})
}

// watch는 노드 알림을 상태로 바꿔 보낸다. 같은 상태는 다시 보내지 않는다.
func watch(ctx context.Context, lc *local.Client, acceptRoutes, withKey bool, o *out, cmds <-chan command) {
	var (
		last       []byte
		authURL    string
		lastErr    string
		askedLogin time.Time
	)
	if withKey {
		// 인증 키로 등록하는 중이다. 바로 로그인 링크를 받으면 그 등록을 끊는다.
		askedLogin = time.Now()
	}
	refresh := func() {
		st, err := lc.Status(ctx)
		if err != nil {
			return
		}
		s := fromStatus(st, acceptRoutes)
		if s.Phase == "needs_login" {
			if st.AuthURL != "" {
				authURL = st.AuthURL
			}
			s.AuthURL = authURL
			// 로그인 링크가 아직 없으면 받아 온다(너무 자주 묻지 않는다).
			if s.AuthURL == "" && time.Since(askedLogin) > 30*time.Second {
				askedLogin = time.Now()
				if err := lc.StartLoginInteractive(ctx); err != nil {
					log.Printf("로그인 링크를 받지 못했습니다: %v", err)
				}
			}
		} else {
			authURL = ""
		}
		s.Error = lastErr
		b, _ := json.Marshal(s)
		if string(b) != string(last) {
			last = b
			if err := o.frame(kindJSON, b); err != nil {
				log.Printf("상태를 보내지 못했습니다: %v", err)
			}
		}
	}

	notes := make(chan ipn.Notify, 16)
	go func() {
		defer close(notes)
		for ctx.Err() == nil {
			w, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
			if err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
					continue
				}
			}
			for {
				n, err := w.Next()
				if err != nil {
					break
				}
				select {
				case notes <- n:
				case <-ctx.Done():
					w.Close()
					return
				}
			}
			w.Close()
		}
	}()

	tick := time.NewTicker(10 * time.Second) // 상태가 그대로여도 경로는 바뀔 수 있다
	defer tick.Stop()
	refresh()
	for {
		select {
		case <-ctx.Done():
			return
		case n, ok := <-notes:
			if !ok {
				return
			}
			if n.BrowseToURL != nil {
				authURL = *n.BrowseToURL
			}
			if n.ErrMessage != nil {
				lastErr = *n.ErrMessage
			}
			if n.State != nil && *n.State == ipn.Running {
				lastErr = ""
			}
			refresh()
		case c := <-cmds:
			switch c.Cmd {
			case "login":
				askedLogin = time.Now()
				if err := lc.StartLoginInteractive(ctx); err != nil {
					log.Printf("로그인 시작 실패: %v", err)
				}
			case "logout":
				authURL = ""
				if err := lc.Logout(ctx); err != nil {
					log.Printf("로그아웃 실패: %v", err)
				}
			}
			refresh()
		case <-tick.C:
			refresh()
		}
	}
}

var (
	tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
)

// fromStatus는 노드 상태에서 agent가 쓸 것만 뽑는다. 받을 대역은 IPv4만: 피어 주소(/32)와, 서브넷 경로를 받을 때는
// 피어가 알린 경로. 0/0(exit node)은 넣지 않는다(규칙표가 /0을 받지 않는다).
func fromStatus(st *ipnstate.Status, acceptRoutes bool) Status {
	s := Status{}
	switch st.BackendState {
	case ipn.Running.String():
		s.Phase = "running"
	case ipn.NeedsLogin.String(), ipn.NeedsMachineAuth.String():
		s.Phase = "needs_login"
	case ipn.Starting.String():
		s.Phase = "connecting"
	default:
		s.Phase = "starting"
	}
	if st.BackendState == ipn.NeedsMachineAuth.String() {
		s.Error = "tailnet 관리자가 이 기기를 승인해야 합니다"
	}
	if st.Self != nil {
		s.Self = strings.TrimSuffix(st.Self.DNSName, ".")
		for _, ip := range st.Self.TailscaleIPs {
			if ip.Is4() {
				s.Addresses = append(s.Addresses, netip.PrefixFrom(ip, 32).String())
			}
		}
	}
	if s.Phase != "running" {
		return s
	}
	seen := map[netip.Prefix]bool{}
	var routes []netip.Prefix
	add := func(p netip.Prefix) {
		p = p.Masked()
		if p.Addr().Is4() && p.Bits() > 0 && !seen[p] {
			seen[p] = true
			routes = append(routes, p)
		}
	}
	peers := make([]*ipnstate.PeerStatus, 0, len(st.Peer))
	for _, p := range st.Peer {
		peers = append(peers, p)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].HostName < peers[j].HostName })
	for _, p := range peers {
		pe := Peer{Name: p.HostName, Online: p.Online}
		for _, ip := range p.TailscaleIPs {
			if ip.Is4() && tailnetV4.Contains(ip) {
				pe.Address = ip.String()
				add(netip.PrefixFrom(ip, 32))
			}
		}
		if acceptRoutes && p.PrimaryRoutes != nil {
			for _, r := range p.PrimaryRoutes.All() {
				if r.Addr().Is4() && r.Bits() > 0 {
					pe.Routes = append(pe.Routes, r.Masked().String())
					add(r)
				}
			}
		}
		s.Peers = append(s.Peers, pe)
	}
	sort.Slice(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
	for _, r := range routes {
		s.Routes = append(s.Routes, r.String())
	}
	return s
}
