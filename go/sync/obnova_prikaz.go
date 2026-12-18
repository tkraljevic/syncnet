package sync

// Rokovi članstva i ovlasti na pločici razmjene i na stranici Sinkronizacija
// (G9a; Odluke (18. 10. 2026.)): pločica pokazuje samo rokove koji traže
// pažnju (manje od 30 dana, pričuva, isteklo) i ovlasti obnovljene u zadnjih
// 7 dana; puni rokovi su na stranici Ovo računalo i mreža i u stupcu Član.

import (
	"context"
	"time"
)

// danaObnovljeneOvlasti je koliko dana pločica javlja obnovljenu ovlast
const danaObnovljeneOvlasti = 7

// VlastitiRokovi su rok članstva ovog računala i, kad nema ključ mreže, rok
// njegove ovlasti za primanje; nil kad ih nema
func (s *Service) VlastitiRokovi(ctx context.Context) (clanstvo, ovlast *Rok) {
	n := s.NetworkInfo()
	if n == nil {
		return nil, nil
	}
	sada := time.Now()
	m, err := s.izabranoClanstvo(ctx, s.node.ID)
	if err != nil {
		m = s.myMembership(ctx) // isteklo i bez pričuve: rok iz zadnjeg koje je stiglo
	}
	if m != nil {
		r := rokZa(m.ExpiresAt, sada, true)
		clanstvo = &r
	}
	if o := s.ovlastZaObnovu(ctx, s.node.ID, s.node.PublicKey()); o != nil && !n.DrziKljuc {
		r := rokZa(o.ExpiresAt, sada, false)
		ovlast = &r
	}
	return clanstvo, ovlast
}

// upozorenjaRokova su upozorenja o rokovima za pločicu: vlastito članstvo i
// ovlast, a na računalu koje prima i članovi kojima rok ističe ili je u
// pričuvi, te obnovljene ovlasti
func (s *Service) upozorenjaRokova(ctx context.Context, clanovi []Member) []Upozorenje {
	n := s.NetworkInfo()
	if n == nil {
		return nil
	}
	clanstvo, ovlast := s.VlastitiRokovi(ctx)
	var out []Upozorenje
	for _, u := range []*Upozorenje{upozorenjeClanstva(clanstvo, n.DrziKljuc), upozorenjeOvlasti(ovlast)} {
		if u != nil {
			out = append(out, *u)
		}
	}
	if n.CanAdmit {
		out = append(out, s.upozorenjaClanova(ctx, clanovi)...)
	}
	return append(out, s.obnovljeneOvlasti(ctx, n.DrziKljuc)...)
}

// upozorenjeClanstva je upozorenje o roku članstva ovog računala, ili nil.
// Računalo s ključem mreže obnavlja sebi članstvo samo, gumbom ili uz
// razmjenu, i prima druga računala i s isteklim članstvom, pa za njega
// isteklo članstvo ima svoje vrste.
func upozorenjeClanstva(r *Rok, drziKljuc bool) *Upozorenje {
	if r == nil {
		return nil
	}
	vrsta := map[string]VrstaUpozorenja{
		RokIstjece: UpozorenjeClanstvoIstjece,
		RokPricuva: UpozorenjeClanstvoUPricuvi,
		RokIsteklo: UpozorenjeClanstvoIsteklo,
	}
	if drziKljuc && r.Stanje != RokIstjece {
		vrsta = map[string]VrstaUpozorenja{
			RokPricuva: UpozorenjeClanstvoKljucaUPricuvi,
			RokIsteklo: UpozorenjeClanstvoKljucaIsteklo,
		}
	}
	return upozorenjeRoka(vrsta, r)
}

// upozorenjeOvlasti je upozorenje o roku ovlasti ovog računala, ili nil
func upozorenjeOvlasti(r *Rok) *Upozorenje {
	if r == nil {
		return nil
	}
	return upozorenjeRoka(map[string]VrstaUpozorenja{
		RokIstjece: UpozorenjeOvlastIstjece,
		RokIsteklo: UpozorenjeOvlastIstekla,
	}, r)
}

// upozorenjeRoka je upozorenje vrste koju stanju roka r daje vrsta, ili
// nil kad za to stanje upozorenja nema
func upozorenjeRoka(vrsta map[string]VrstaUpozorenja, r *Rok) *Upozorenje {
	v, ok := vrsta[r.Stanje]
	if !ok {
		return nil
	}
	return &Upozorenje{Vrsta: v, Do: r.Do}
}

// upozorenjaClanova: drugi članovi kojima članstvo ističe za manje od 30
// dana ili je u pričuvi, po jedno upozorenje za svako stanje
func (s *Service) upozorenjaClanova(ctx context.Context, clanovi []Member) []Upozorenje {
	istjece, pricuva := s.clanoviPoRoku(ctx, clanovi)
	var out []Upozorenje
	if len(istjece) > 0 {
		out = append(out, Upozorenje{Vrsta: UpozorenjeClanoviIstjecu, Racunala: istjece})
	}
	if len(pricuva) > 0 {
		out = append(out, Upozorenje{Vrsta: UpozorenjeClanoviUPricuvi, Racunala: pricuva})
	}
	return out
}

// clanoviPoRoku su drugi valjani članovi s rokom koji ističe i oni u
// pričuvi, imenom i rokom članstva
func (s *Service) clanoviPoRoku(ctx context.Context, clanovi []Member) (istjece, pricuva []RokRacunala) {
	for _, m := range clanovi {
		if m.IsSelf || !m.Valid {
			continue
		}
		switch m.Rok.Stanje {
		case RokIstjece:
			istjece = append(istjece, RokRacunala{Ime: s.imeRacunala(ctx, m.DeviceID), Do: m.ExpiresAt})
		case RokPricuva:
			pricuva = append(pricuva, RokRacunala{Ime: s.imeRacunala(ctx, m.DeviceID), Do: m.ExpiresAt})
		}
	}
	return istjece, pricuva
}

// obnovljeneOvlasti: ovlasti za primanje obnovljene u zadnjih 7 dana. Na
// računalu s ključem mreže one koje je ono obnovilo, na drugom njegova
// vlastita. Obnovljena je ovlast koja u knjizi ima raniju verziju.
func (s *Service) obnovljeneOvlasti(ctx context.Context, kljucMreze bool) []Upozorenje {
	ovlasti, err := s.ListOvlasti(ctx)
	if err != nil {
		return nil
	}
	od := time.Now().AddDate(0, 0, -danaObnovljeneOvlasti)
	var out []Upozorenje
	for _, o := range ovlasti {
		switch {
		case !s.javljaOvlast(o, od, kljucMreze) || !s.imaRanijuOvlast(ctx, o.DeviceID):
		case o.DeviceID == s.node.ID:
			out = append(out, Upozorenje{Vrsta: UpozorenjeOvlastObnovljena, Kad: o.IssuedAt, Do: o.ExpiresAt})
		default:
			out = append(out, Upozorenje{Vrsta: UpozorenjeOvlastRacunalaObnovljena, Racunalo: s.imeRacunala(ctx, o.DeviceID), Do: o.ExpiresAt})
		}
	}
	return out
}

// javljaOvlast: važeća ovlast izdana od od, koju je izdalo ovo računalo
// (s ključem mreže) ili koja je njegova (bez ključa)
func (s *Service) javljaOvlast(o Primatelj, od time.Time, kljucMreze bool) bool {
	if !o.Valid || o.IssuedAt.Before(od) {
		return false
	}
	if kljucMreze {
		return o.IssuedBy == s.node.ID
	}
	return o.DeviceID == s.node.ID
}

// imaRanijuOvlast javlja ima li ovlast računala id u knjizi više od jedne
// verzije, tj. je li obnovljena
func (s *Service) imaRanijuOvlast(ctx context.Context, id string) bool {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions WHERE entity = ? AND entity_id = ? AND archived = 0`, EntityOvlasti, id).Scan(&n)
	return err == nil && n > 1
}
