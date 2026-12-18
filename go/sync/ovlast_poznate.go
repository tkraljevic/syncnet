package sync

// Koja ovlast za primanje vrijedi i s kojim trenutkom se izdaje nova
// (Odluke (30. 10. 2026.)).
//
// Prikaz, obnova i vlastita ovlast čitaju ovlasti kao opoziv
// (ovlastiCvora): iz tablice i iz svih verzija u knjizi, samo one koje je
// potpisao ključ mreže i koje nisu opozvane. Od njih vrijedi zadnja izdana.
//
// Nova ovlast i novo članstvo nose trenutak iza zadnjeg poznatog opoziva
// iste vrste i istog ključa, jer opoziv vrijedi za svaku potvrdu izdanu do
// svog trenutka (opozvano), i kad sat ovog računala kasni.

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// zadnjaOvlast je od zadanih ovlasti zadnja izdana za ključ kljuc, ili nil
func zadnjaOvlast(ovlasti []syncnet.Ovlast, kljuc string) *syncnet.Ovlast {
	var zadnja *syncnet.Ovlast
	for i := range ovlasti {
		o := &ovlasti[i]
		if o.DeviceKey == kljuc && (zadnja == nil || kasnijaOvlast(*o, *zadnja)) {
			zadnja = o
		}
	}
	return zadnja
}

// kasnijaOvlast: a je izdana kasnije od b, ili u istom trenutku s kasnijim
// rokom
func kasnijaOvlast(a, b syncnet.Ovlast) bool {
	if c := a.IssuedAt.Compare(b.IssuedAt); c != 0 {
		return c > 0
	}
	return a.ExpiresAt.After(b.ExpiresAt)
}

// boljaOvlast: a je za prikaz bolja od b u trenutku sada. Prednost ima
// ovlast koja je sada u roku, kao kod vlastite ovlasti (mojaOvlast), a
// među jednakima kasnije izdana (kasnijaOvlast).
func boljaOvlast(a, b syncnet.Ovlast, sada time.Time) bool {
	if ua, ub := uRoku(a, sada), uRoku(b, sada); ua != ub {
		return ua
	}
	return kasnijaOvlast(a, b)
}

// zadnjeOvlasti su za svako računalo, od ovlasti koje vrijede
// (vazeceOvlasti), zadnja izdana koja je sada u roku, a kad takve nema,
// zadnja izdana (boljaOvlast); poredane po imenu računala
func (s *Service) zadnjeOvlasti(ctx context.Context) ([]syncnet.Ovlast, error) {
	sve, err := s.vazeceOvlasti(ctx, func(syncnet.Ovlast) bool { return true })
	if err != nil {
		return nil, err
	}
	sada := time.Now()
	po := map[string]syncnet.Ovlast{}
	for _, o := range sve {
		if z, ima := po[o.DeviceID]; !ima || boljaOvlast(o, z, sada) {
			po[o.DeviceID] = o
		}
	}
	out := make([]syncnet.Ovlast, 0, len(po))
	for _, o := range po {
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b syncnet.Ovlast) int { return cmp.Compare(a.DeviceID, b.DeviceID) })
	return out, nil
}

// uRoku: ovlast vrijedi u trenutku t (izdana do t, a rok nije prošao)
func uRoku(o syncnet.Ovlast, t time.Time) bool {
	return !t.Before(o.IssuedAt) && (o.ExpiresAt.IsZero() || !t.After(o.ExpiresAt))
}

// nevazenjeRoka je zašto ovlast u trenutku t ne vrijedi po roku; prazno
// kad vrijedi
func nevazenjeRoka(o syncnet.Ovlast, t time.Time) Nevazenje {
	switch {
	case t.Before(o.IssuedAt):
		return Nevazenje{ZastoNevazi: NevaziOvlastPrije, Do: o.IssuedAt}
	case !uRoku(o, t):
		return Nevazenje{ZastoNevazi: NevaziOvlastIstekla, Do: o.ExpiresAt}
	}
	return Nevazenje{}
}

// novaOvlast potpisuje ključem mreže ovlast za primanje računala id s
// ključem pub, s trenutkom iza zadnjeg poznatog opoziva tog ključa
// (nakonOpoziva)
func (s *Service) novaOvlast(ctx context.Context, network syncnet.NetworkKey, id string, pub ed25519.PublicKey) (syncnet.Ovlast, error) {
	od, err := s.nakonOpoziva(ctx, OpozivOvlasti, syncnet.PublicKeyString(pub), time.Now(), network.Public)
	if err != nil {
		return syncnet.Ovlast{}, err
	}
	return network.OvlastiOd(id, pub, s.node.ID, od, OvlastValidity)
}

// nakonOpoziva je trenutak izdavanja nove potvrde te vrste za ključ kljuc:
// sada, ili sekunda iza najkasnijeg opoziva te vrste i ključa koji je
// potpisao jedan od ovlastenih, kad taj nije prije sada. Opoziv s drugim
// potpisom potvrdu ne opoziva, pa ni ne pomiče trenutak.
func (s *Service) nakonOpoziva(ctx context.Context, vrsta, kljuc string, sada time.Time, ovlasteni ...ed25519.PublicKey) (time.Time, error) {
	opozivi, err := s.opoziviKljuca(ctx, vrsta, kljuc)
	if err != nil {
		return time.Time{}, err
	}
	od := sada.UTC().Truncate(time.Second)
	for _, op := range opozivi {
		if !op.IssuedAt.Before(od) && op.Potpisao(ovlasteni...) {
			od = op.IssuedAt.UTC().Truncate(time.Second).Add(time.Second)
		}
	}
	return od, nil
}
