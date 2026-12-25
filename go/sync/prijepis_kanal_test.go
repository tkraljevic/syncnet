package sync

// Prijepis potvrde u kanalu koji ne prate svi ne vrijedi kao potvrda u
// zajedničkom kanalu: računalo koje taj kanal ne prati nikad ga ne dobije.

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

const kanalPrijepisa = "primjer/7/2026"

// prijepisUKanalu je isti zapis u verziji računala c, u kanalu kanalPrijepisa
func prijepisUKanalu(t *testing.T, c *Service, v ledger.Version) ledger.Version {
	t.Helper()
	p := potpisanaProbe(t, nil, c.node.ID, v.Entity, v.EntityID, string(v.Payload))
	p.Channel = kanalPrijepisa
	var err error
	if p.Potpis, p.KljucAutora, err = syncnet.PotpisiVerziju(c.node.key, Protocol, PodaciVerzije(p)); err != nil {
		t.Fatal(err)
	}
	return p
}

// mrezaPrijepisa: računalo d razgovara samo s b i ne prati kanalPrijepisa.
// Vraća i verzije nepoznatog autora, po entitetu: opoziv računala x, članstvo
// računala novi i potvrdu aplikacije. naD javlja vrijede li na računalu d.
func mrezaPrijepisa(t *testing.T) (b, c, d *Service, potvrde map[string]ledger.Version, naD func(entitet string) bool) {
	t.Helper()
	osn, cl := mrezaPotvrda(t, "laptop-b", "laptop-c", "laptop-d", "laptop-x")
	b, c, d = cl[0], cl[1], cl[2]
	x, novi := cl[3], rubniCvor(t, "laptop-n")
	razgovaraj(t, b, osn)
	razgovaraj(t, d, osn)
	d.SetWantsAll(false)
	for _, s := range []*Service{b, d} {
		prijaviPotvrde(t, s)
	}
	m, err := osn.network.Admit("laptop-n", novi.javni(), "ured-a", MembershipValidity)
	if err != nil {
		t.Fatal(err)
	}
	potvrde = map[string]ledger.Version{
		EntityOpozivi:     opozivUVerziji(t, OpozivClanstva, x, osn, true),
		EntityMemberships: clanstvoUVerziji(t, m),
		entitetPotvrda:    potvrdaUVerziji(t, zapisiPotvrdu(t, osn, "racun-1")),
	}
	return b, c, d, potvrde, func(entitet string) bool {
		t.Helper()
		switch entitet {
		case EntityOpozivi:
			return !pusta(t, d, x)
		case EntityMemberships:
			return pusta(t, d, novi)
		}
		return len(verzijeEntiteta(t, d, entitet)) > 0
	}
}

// Potvrda koju računalo ima samo u drugom kanalu nije u knjizi za druge: kad
// verzija koja je nosi ne može u knjigu, računalo je upiše kao svoju. Isto je
// kad takav prijepis stigne istom porukom.
func TestPrijepisUDrugomKanaluNijeUKnjizi(t *testing.T) {
	for _, istaPoruka := range []bool{false, true} {
		b, c, d, potvrde, naD := mrezaPrijepisa(t)
		for entitet, v := range potvrde {
			if naD(entitet) {
				t.Fatalf("polazno: %s već vrijedi", entitet)
			}
			prijepis := prijepisUKanalu(t, c, v)
			poruka := []ledger.Version{v, prijepis}
			if !istaPoruka {
				poruka = poruka[:1]
				if n, err := b.rec.Apply(ctxRub, []ledger.Version{prijepis}); n != 1 || err != nil {
					t.Fatalf("polazno: %d, %v", n, err)
				}
			}
			for range 2 { // ponovljena poruka ne piše ništa
				if err := b.potvrdeZaTest(poruka...); err != nil {
					t.Fatal(err)
				}
			}
			if n := vlastitihVerzija(t, b, entitet, v.EntityID); n != 1 {
				t.Errorf("ista poruka %v, %s: %d vlastitih verzija, očekivana 1", istaPoruka, entitet, n)
			}
		}
		razgovaraj(t, d, b)
		for entitet := range potvrde {
			if !naD(entitet) {
				t.Errorf("ista poruka %v, %s: ne vrijedi na trećem računalu", istaPoruka, entitet)
			}
		}
	}
}

// Sažimanje ostavlja potvrdu u zajedničkom kanalu i kad je njezin prijepis u
// drugom kanalu, ili u drugom obliku, nastao poslije
func TestSazimanjeUzPrijepisPotvrde(t *testing.T) {
	for ime, prijepis := range map[string]func(*testing.T, *Service, ledger.Version) ledger.Version{
		"drugi kanal": prijepisUKanalu,
		"niz znakova": func(t *testing.T, c *Service, v ledger.Version) ledger.Version {
			b, err := json.Marshal(string(v.Payload))
			if err != nil {
				t.Fatal(err)
			}
			return potpisanaProbe(t, c.node.key, c.node.ID, v.Entity, v.EntityID, string(b))
		},
	} {
		b, c, d, potvrde, naD := mrezaPrijepisa(t)
		delete(potvrde, entitetPotvrda) // njezino pravilo sažimanja pripada aplikaciji
		for _, v := range potvrde {
			if err := b.potvrdeZaTest(v); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := b.rec.Record(ctxRub, b.db, entitetProbe, "poslije", map[string]int{"a": 1}); err != nil {
			t.Fatal(err)
		}
		var prijepisi []ledger.Version
		for _, v := range potvrde {
			prijepisi = append(prijepisi, prijepis(t, c, v))
		}
		z := potpisanaProbe(t, nil, c.node.ID, entitetProbe, "z", `{"a":1}`)
		z.Channel = prijepisi[0].Channel
		if n, err := b.rec.Apply(ctxRub, append(prijepisi, z)); n != len(prijepisi)+1 || err != nil {
			t.Fatalf("polazno: %d, %v", n, err)
		}
		if _, err := b.rec.Compact(ctxRub, time.Now().Add(time.Hour),
			ledger.ZadrziPo{Entity: EntityOpozivi, Kljuc: "$"}, ledger.ZadrziPo{Entity: EntityMemberships, Kljuc: "$"}); err != nil {
			t.Fatal(err)
		}
		razgovaraj(t, d, b)
		for entitet := range potvrde {
			if !naD(entitet) {
				t.Errorf("%s, %s: ne vrijedi na trećem računalu", ime, entitet)
			}
		}
	}
}
