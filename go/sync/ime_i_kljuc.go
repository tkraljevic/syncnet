package sync

// Čije je ime kad ga po članstvima nose dva ključa.
//
// Članstvo smije potpisati ključ mreže ili ovlašteni primatelj, a primatelj
// za računalo tog imena možda ne zna. Trenutak izdavanja upisuje sam, pa
// „prvo izdano” ne govori pouzdano čije je ime. Zato redom vrijedi:
//
//  1. ključ s valjanim članstvom koje je potpisao ključ mreže;
//  2. ključ koji je ključ mreže ikad potvrdio uz to ime, dok ima bilo koje
//     valjano članstvo, i kad ga je obnovio ovlašteni primatelj;
//  3. ključ iz prvog izdanog članstva.
//
// Kad su u istom redu dva ključa, vrijedi onaj koji je prije potvrđen, a
// sukob ide u dnevnik. Isto pravilo drže izbor članstva (izaberi), članstvo
// pokazano u certifikatu (imePokazanog) i potpis autora nad verzijom
// (vezanUzIme). Računalo koje je primio samo primatelj ovim nije zaštićeno
// od drugog primatelja.

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
)

// Redovi prednosti ključa pod istim imenom, jači prvi
const (
	potvrdenSada = iota
	potvrdenPrije
	bezPotvrdeMreze
)

// bezKraja je kraj članstva koje nema rok
var bezKraja = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

// prednost ključa pod jednim imenom: red iz pravila, pa mjesto prvog
// članstva ključem mreže među svim članstvima, koja idu redom izdavanja
type prednost struct{ red, mjesto int }

// ispred: ključ s prednošću a ima ime, a ne onaj s prednošću b
func (a prednost) ispred(b prednost) bool {
	return cmp.Or(cmp.Compare(a.red, b.red), cmp.Compare(a.mjesto, b.mjesto)) < 0
}

// prednostKljuca je prednost ključa iz članstva m pod njegovim imenom.
// Opozvano članstvo ključem mreže se ne broji, a isteklo da.
func (p *poznataClanstva) prednostKljuca(ctx context.Context, m syncnet.Membership) prednost {
	out := prednost{red: bezPotvrdeMreze}
	for i, x := range p.sva {
		if x.DeviceID != m.DeviceID || x.DeviceKey != m.DeviceKey || !p.potvrdaMreze(ctx, x) {
			continue
		}
		if out.red == bezPotvrdeMreze {
			out = prednost{red: potvrdenPrije, mjesto: i}
		}
		if p.vrijedi(ctx, x) {
			out.red = potvrdenSada
			break
		}
	}
	return out
}

// potvrdaMreze: članstvo je potpisao ključ mreže i nije opozvano; rok se ne
// gleda
func (p *poznataClanstva) potvrdaMreze(ctx context.Context, m syncnet.Membership) bool {
	return m.Primatelj == nil && potpisDoMreze(p.mreza, m) && p.s.opozivClanstva(ctx, p.mreza, m) == nil
}

// imePokazanog je ime iz članstva koje je računalo pokazalo u certifikatu,
// kad ime pripada njegovu ključu, inače "". Članstvo primatelja ne uzima
// ime ničemu što ovaj čvor već zna (provjeriImeDrugog). Uz članstvo ključem
// mreže gleda se pravilo, kao da je već u knjizi, a zapis računala se ne
// gleda: njega piše bilo koji član.
func (p *poznataClanstva) imePokazanog(ctx context.Context, m syncnet.Membership) string {
	if m.Primatelj != nil {
		pub, err := syncnet.ParsePublicKey(m.DeviceKey)
		if err != nil || p.s.provjeriImeDrugog(ctx, m.DeviceID, pub) != nil {
			return ""
		}
		return m.DeviceID
	}
	uz := poznataClanstva{s: p.s, mreza: p.mreza, sva: redomIzdavanja(append(slices.Clone(p.sva), m))}
	if iz := uz.izabrano(ctx, m.DeviceID); m.DeviceID == p.s.node.ID || iz == nil || iz.DeviceKey != m.DeviceKey {
		return ""
	}
	return m.DeviceID
}

// zaPokazivanje je članstvo koje ovaj čvor pokazuje u certifikatu: zadnje
// ključem mreže dok mu rok traje, jer ono nosi prednost na ime i ondje gdje
// za njega još ne znaju, a inače vlastito, makar ga je obnovio primatelj
func (p *poznataClanstva) zaPokazivanje(ctx context.Context) *syncnet.Membership {
	kljuc, sada := p.s.node.PublicKey(), time.Now()
	for _, m := range slices.Backward(clanstvaKljuca(p.potpisanaImena(p.s.node.ID), kljuc)) {
		if izdaoKljucMreze(m) && m.ExpiresAt.After(sada) && p.vrijedi(ctx, m) {
			return &m
		}
	}
	return p.vlastito(ctx)
}

// redomIzdavanja poreda članstva, najranije izdano prvo; izdana u istoj
// sekundi ostaju redom kojim su zadana
func redomIzdavanja(sva []syncnet.Membership) []syncnet.Membership {
	slices.SortStableFunc(sva, func(a, b syncnet.Membership) int { return a.IssuedAt.Compare(b.IssuedAt) })
	return sva
}

// vezanUzIme: verzija pod imenom id smije nositi potpis ključem kljuc.
// Ključ koji je potvrdio ključ mreže smije uvijek, i istekao i opozvan: opoziv
// ne poništava već potpisane verzije. Ključ koji je pod tim imenom primio samo
// primatelj smije dok ključ mreže to ime nije dao drugom ključu, dok ime po
// pravilu ima, ili ako ga je imao u drugo vrijeme (imaoIme).
func (p *poznataClanstva) vezanUzIme(ctx context.Context, id, kljuc string) bool {
	potpisana := p.potpisanaImena(id)
	moja := clanstvaKljuca(potpisana, kljuc)
	if len(moja) == 0 || slices.ContainsFunc(moja, izdaoKljucMreze) {
		return len(moja) > 0
	}
	tudja := potvrdenih(potpisana)
	if len(tudja) == 0 {
		return true
	}
	if iz := p.izabrano(ctx, id); iz != nil && iz.DeviceKey == kljuc {
		return true
	}
	return p.imaoIme(ctx, moja, tudja)
}

// izdaoKljucMreze: članstvo nema primatelja, dakle potpisao ga je ključ mreže
func izdaoKljucMreze(m syncnet.Membership) bool { return m.Primatelj == nil }

// clanstvaKljuca su zadana članstva s ključem kljuc
func clanstvaKljuca(clanstva []syncnet.Membership, kljuc string) []syncnet.Membership {
	return slices.DeleteFunc(slices.Clone(clanstva), func(m syncnet.Membership) bool { return m.DeviceKey != kljuc })
}

// potvrdenih su od zadanih potpisanih članstava jednog imena sva članstva
// ključeva koje je uz to ime potvrdio ključ mreže, i ona koja je poslije
// obnovio primatelj
func potvrdenih(potpisana []syncnet.Membership) []syncnet.Membership {
	potvrden := map[string]bool{}
	for _, m := range potpisana {
		if izdaoKljucMreze(m) {
			potvrden[m.DeviceKey] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(potpisana), func(m syncnet.Membership) bool { return !potvrden[m.DeviceKey] })
}

// imaoIme: jedno od članstava moja, koja je izdao primatelj, ne preklapa se
// ni s jednim članstvom tudja. Vrijeme koje upisuje primatelj nije dokaz da
// je ime imao prije: to potvrđuje samo opoziv ključem mreže. Zato članstvo s
// ranijim datumom ne uzima ime, a potpisi računala koje je opozvano pa
// zamijenjeno novim istog imena vrijede i dalje.
func (p *poznataClanstva) imaoIme(ctx context.Context, moja, tudja []syncnet.Membership) bool {
	sada := time.Now()
	return slices.ContainsFunc(moja, func(m syncnet.Membership) bool {
		opozvano, opozvan := p.opozvaoKljucMreze(ctx, m)
		return !m.IssuedAt.After(sada) && !slices.ContainsFunc(tudja, func(t syncnet.Membership) bool {
			prije := opozvan && !opozvano.After(t.IssuedAt)
			return !prije && m.IssuedAt.Before(p.krajClanstva(ctx, t))
		})
	})
}

// krajClanstva je trenutak od kojeg članstvo više ne vrijedi: istek s
// pričuvom ili raniji opoziv ključem mreže. Članstvo bez roka samo ne ističe.
func (p *poznataClanstva) krajClanstva(ctx context.Context, m syncnet.Membership) time.Time {
	kraj := m.ExpiresAt.Add(PricuvniRok)
	if m.ExpiresAt.IsZero() {
		kraj = bezKraja
	}
	if opozvano, ima := p.opozvaoKljucMreze(ctx, m); ima && opozvano.Before(kraj) {
		return opozvano
	}
	return kraj
}

// opozvaoKljucMreze je trenutak prvog opoziva članstva m ključem mreže. Kad
// se opozivi ne daju pročitati, kao da ga nema: tada se ime ne oslobađa, a
// verzija čeka.
func (p *poznataClanstva) opozvaoKljucMreze(ctx context.Context, m syncnet.Membership) (time.Time, bool) {
	opozivi, err := p.s.opoziviKljuca(ctx, OpozivClanstva, m.DeviceKey)
	if err != nil {
		return time.Time{}, false
	}
	var prvi time.Time
	for _, op := range opozivi {
		if pokrivaju([]Opoziv{op}, pokrivenoOd(m), p.mreza) && (prvi.IsZero() || op.OpozvanoAt.Before(prvi)) {
			prvi = op.OpozvanoAt
		}
	}
	return prvi, !prvi.IsZero()
}
