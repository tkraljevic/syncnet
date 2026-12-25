package sync

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Dok razmjena s jednim računalom traje, automatski krug i dalje zove ostala,
// a to računalo ne zove ponovno.
func TestSporaRazmjenaNeZadrzavaOstale(t *testing.T) {
	c := clanovi(t, "laptop-teren", "ured", "rezervno-racunalo")
	laptop, ured, sporo := c[0], c[1], c[2]
	upoznaj(t, laptop, ured, "10.0.2.7:4710")
	upoznaj(t, laptop, sporo, "10.0.2.8:4710")

	ctx, otkazi := context.WithCancel(ctxRub)
	var poziviSporom, poziviUredu atomic.Int32
	uredTriput := make(chan struct{})
	laptop.dial = func(_ context.Context, kamo string) (net.Conn, error) {
		if kamo == "10.0.2.8:4710" {
			poziviSporom.Add(1)
			<-ctx.Done() // traje do kraja testa
			return nil, ctx.Err()
		}
		if poziviUredu.Add(1) == 3 {
			close(uredTriput)
		}
		return nil, errors.New("veza odbijena")
	}
	gotovo := make(chan struct{})
	go func() {
		laptop.RunAutoSync(ctx, 10*time.Millisecond)
		close(gotovo)
	}()
	select {
	case <-uredTriput:
	case <-time.After(30 * time.Second):
		t.Errorf("ured je pozvan %d puta dok traje razmjena s drugim računalom", poziviUredu.Load())
	}
	if n := poziviSporom.Load(); n != 1 {
		t.Errorf("računalo s kojim razmjena traje pozvano je %d puta", n)
	}
	otkazi()
	<-gotovo
	if _, traje := laptop.uRazmjeni.Load(sporo.node.ID); traje {
		t.Error("nakon kraja razmjene računalo i dalje vrijedi kao zauzeto")
	}
}
