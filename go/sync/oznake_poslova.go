package sync

import "context"

// Imena poslova razmjene u snimci potrošnje resursa i u tablici „Poslovi u
// pozadini”.
const (
	PosaoSlanje   = "razmjena – slanje"
	PosaoPrimanje = "razmjena – primanje"
)

// OmotPosla označava posao razmjene za snimku potrošnje resursa i bilježi
// koliko je trajao. Zadaje ga program (paket potrosnja); peers ga ne
// uvozi, da razmjena ne ovisi o ostatku programa.
type OmotPosla func(ctx context.Context, ime string, f func(context.Context))

// PostaviOmotPosla zadaje omot za poslove razmjene. Zove se prije Serve i
// RunAutoSync; bez omota posao radi bez oznake.
func (s *Service) PostaviOmotPosla(o OmotPosla) { s.omotPosla.Store(&o) }

// posao pokreće f pod omotom, ako je zadan
func (s *Service) posao(ctx context.Context, ime string, f func(context.Context)) {
	if o := s.omotPosla.Load(); o != nil && *o != nil {
		(*o)(ctx, ime, f)
		return
	}
	f(ctx)
}
