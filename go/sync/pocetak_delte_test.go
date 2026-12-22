package sync

import (
	"crypto/ed25519"
	"fmt"
	"testing"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

func TestIduciPocetak(t *testing.T) {
	v := []ledger.Version{{NodeID: "cvor-a"}, {NodeID: "cvor-b", Channel: "primjer/7/2026"}}
	for _, c := range []struct {
		poslano  []ledger.Version
		skraceno bool
		zelim    *string
	}{
		{v, true, new("cvor-b|primjer/7/2026")},
		{v[:1], true, new("cvor-a")},
		{[]ledger.Version{{}}, true, new("")}, // autor bez imena, zajednički kanal
		{v, false, nil},
		{nil, true, nil},
	} {
		if got := iduciPocetak(c.poslano, c.skraceno); opisPocetka(got) != opisPocetka(c.zelim) {
			t.Errorf("%d poslanih, skraćeno %v: %s, želim %s", len(c.poslano), c.skraceno, opisPocetka(got), opisPocetka(c.zelim))
		}
	}
}

// opisPocetka razlikuje početak kojeg nema od praznog ključa
func opisPocetka(p *string) string {
	if p == nil {
		return "bez početka"
	}
	return fmt.Sprintf("iza %q", *p)
}

// cekaClanstvo je cekaClanstvoAutora za autora autor-novi
func cekaClanstvo(t *testing.T, a, b *Service) (autor ed25519.PublicKey, cekaju []ledger.Version) {
	t.Helper()
	return cekaClanstvoAutora(t, a, b, "autor-novi")
}

// cekaClanstvoAutora izjednači dva člana iste mreže i prvome u knjigu upiše
// tri potpisane verzije zadanog autora, čiji je ključ ispred svih ostalih.
// Drugi za tog autora još nema članstvo, pa te verzije kod njega čekaju. U
// poruku stane jedna verzija.
func cekaClanstvoAutora(t *testing.T, a, b *Service, ime string) (autor ed25519.PublicKey, cekaju []ledger.Version) {
	t.Helper()
	a.SetWantsAll(true)
	b.SetWantsAll(true)
	izjednaci(t, a, b)
	autor, kljuc := noviKljuc(t)
	for i := range 3 {
		cekaju = append(cekaju, potpisanaProbe(t, kljuc, ime, entitetProbe, fmt.Sprint("n", i), `{"n":1}`))
	}
	if n, err := a.rec.Apply(ctxRub, cekaju); err != nil || n != len(cekaju) {
		t.Fatalf("priprema: %d, %v", n, err)
	}
	t.Cleanup(SuziDeltu(1))
	return autor, cekaju
}

// Verzije koje čekaju članstvo same pune poruku, a članstvo stoji u ključu
// iza njih. Bez nastavka iza zadnjeg poslanog ključa ne bi stiglo nikad.
// Vrijedi u obje uloge.
func TestClanstvoIzaVerzijaKojeCekaju(t *testing.T) {
	for _, zoveA := range []bool{true, false} {
		t.Run(fmt.Sprintf("zove pošiljatelj %v", zoveA), func(t *testing.T) {
			a := rubnaMreza(t, "cvor-a")
			b := primateljOd(t, a)
			autor, cekaju := cekaClanstvo(t, a, b)
			m, err := a.izdajClanstvo(ctxRub, "autor-novi", autor)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.saveMembership(ctxRub, m); err != nil {
				t.Fatal(err)
			}
			for range 12 {
				if zoveA {
					razgovaraj(t, a, b)
				} else {
					razgovaraj(t, b, a)
				}
			}
			for _, v := range cekaju {
				if u := procitaniRedak(t, b, v.VersionID); u == nil || u.Potpis != v.Potpis {
					t.Errorf("%s nije stigla s potpisom: %+v", v.EntityID, u)
				}
			}
			if p := a.pocetakDelte(syncnet.PublicKeyString(b.javni())); p != nil {
				t.Errorf("sve je poslano, a delta kreće %s", opisPocetka(p))
			}
		})
	}
}

// zaostatak upiše n verzija jednog autora, čiji je ključ iza onih koje
// čekaju, i vrati koliko ih je drugi čvor dosad upisao
func zaostatak(t *testing.T, a, b *Service, n int) (stiglo func() int) {
	t.Helper()
	var vv []ledger.Version
	for i := range n {
		vv = append(vv, stalnaVerzija(fmt.Sprintf("0190a000-0000-7000-8000-%012d", 701+i), "cvor-c", "", fmt.Sprint("z", i), `{"n":1}`))
	}
	upisiStalno(t, a, vv...)
	return func() (ima int) {
		for _, v := range vv {
			if imaVerziju(t, b, v.VersionID) {
				ima++
			}
		}
		return ima
	}
}

// Jedan ključ koji čeka i sam puni poruku ne zaustavi krug: zaostatak iza
// njega stigne cijeli u jednoj razmjeni. Vrijedi i za autora bez imena, čiji
// je ključ u zajedničkom kanalu prazan niz.
func TestZaostatakIzaKljucaKojiCeka(t *testing.T) {
	for _, autor := range []string{"autor-novi", ""} {
		t.Run(fmt.Sprintf("autor %q", autor), func(t *testing.T) {
			par := clanovi(t, "cvor-a", "laptop-a")
			a, b := par[0], par[1]
			_, cekaju := cekaClanstvoAutora(t, a, b, autor)
			stiglo := zaostatak(t, a, b, 6)
			ishod := jednaRazmjena(t, a, b)
			if n := stiglo(); n != 6 {
				t.Errorf("stiglo %d od 6: %+v", n, ishod)
			}
			if ishod.Krugova > 20 {
				t.Errorf("previše razgovora: %+v", ishod)
			}
			for _, v := range cekaju {
				if imaVerziju(t, b, v.VersionID) {
					t.Errorf("%s je u knjizi bez članstva autora", v.EntityID)
				}
			}
		})
	}
}

// Kad više poruka zaredom nosi samo ono što čeka, razmjena stane nakon tri
// razgovora, a sljedeća nastavi iza ključa na kojem je stala
func TestRazmjenaNastavljaGdjeJeStala(t *testing.T) {
	par := clanovi(t, "cvor-a", "laptop-a")
	a, b := par[0], par[1]
	cekaClanstvo(t, a, b)
	for _, ime := range []string{"autor-novi-2", "autor-novi-3"} {
		_, kljuc := noviKljuc(t)
		v := potpisanaProbe(t, kljuc, ime, entitetProbe, ime, `{"n":1}`)
		if n, err := a.rec.Apply(ctxRub, []ledger.Version{v}); err != nil || n != 1 {
			t.Fatalf("priprema: %d, %v", n, err)
		}
	}
	stiglo := zaostatak(t, a, b, 1)
	if ishod := jednaRazmjena(t, a, b); ishod.Krugova != 3 || stiglo() != 0 {
		t.Errorf("prva razmjena: %+v, stiglo %d", ishod, stiglo())
	}
	if ishod := jednaRazmjena(t, a, b); stiglo() != 1 {
		t.Errorf("druga razmjena nije nastavila: %+v", ishod)
	}
}

// jednaRazmjena je jedna samostalna razmjena čvora a s čvorom b
func jednaRazmjena(t *testing.T, a, b *Service) IshodRazmjene {
	t.Helper()
	peer, err := a.GetPeer(ctxRub, b.node.ID)
	if err != nil || peer == nil {
		t.Fatalf("drugi čvor u popisu: %v", err)
	}
	ishod := a.syncPeers(ctxRub, []Peer{*peer})[b.node.ID]
	if ishod.Greska != nil {
		t.Fatal(ishod.Greska)
	}
	return ishod
}
