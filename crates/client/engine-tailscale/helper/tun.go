package main

import (
	"os"
	"sync"

	tstun "github.com/tailscale/wireguard-go/tun"
)

// MTU는 Tailscale 터널 안 패킷 크기다.
const MTU = 1280

const batch = 16

// pipeTun은 tsnet에 주는 가짜 어댑터다. tsnet이 쓰는 패킷(tailnet → 이 기기)은 표준 출력으로 agent에 보내고,
// agent가 표준 입력으로 준 패킷(이 기기 → tailnet)은 tsnet이 읽어 간다.
type pipeTun struct {
	o      *out
	in     chan []byte
	events chan tstun.Event
	closed chan struct{}
	once   sync.Once
}

func newPipeTun(o *out) *pipeTun {
	t := &pipeTun{o: o, in: make(chan []byte, 1024), events: make(chan tstun.Event, 1), closed: make(chan struct{})}
	t.events <- tstun.EventUp
	return t
}

// inject는 agent가 보낸 패킷을 넣는다. 줄이 차면 버린다(다른 엔진처럼 막지 않는다).
func (t *pipeTun) inject(p []byte) {
	if len(p) == 0 || len(p) > MTU+64 {
		return
	}
	c := make([]byte, len(p))
	copy(c, p)
	select {
	case t.in <- c:
	case <-t.closed:
	default:
	}
}

func (t *pipeTun) Read(slab []byte, packets []tstun.ReadPacket) (int, error) {
	var first []byte
	select {
	case first = <-t.in:
	case <-t.closed:
		return 0, os.ErrClosed
	}
	off := tstun.ReadPacketSpacing
	n := 0
	put := func(p []byte) bool {
		if n >= len(packets) || off+len(p)+tstun.ReadPacketSpacing > len(slab) {
			return false
		}
		copy(slab[off:], p)
		packets[n] = tstun.ReadPacket{Offset: off, Size: len(p)}
		n++
		off += len(p) + tstun.ReadPacketSpacing
		return true
	}
	if !put(first) {
		return 0, tstun.ErrTooManySegments
	}
	for n < len(packets) {
		select {
		case p := <-t.in:
			if !put(p) {
				// 자리가 없으면 다음 읽기로 미룬다.
				select {
				case t.in <- p:
				default:
				}
				return n, nil
			}
		default:
			return n, nil
		}
	}
	return n, nil
}

func (t *pipeTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if offset > len(b) {
			continue
		}
		if err := t.o.frame(kindPacket, b[offset:]); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

func (t *pipeTun) File() *os.File             { return nil }
func (t *pipeTun) MTU() (int, error)          { return MTU, nil }
func (t *pipeTun) Name() (string, error)      { return "sumunjang-ts", nil }
func (t *pipeTun) Events() <-chan tstun.Event { return t.events }
func (t *pipeTun) BatchSize() int             { return batch }

func (t *pipeTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}
