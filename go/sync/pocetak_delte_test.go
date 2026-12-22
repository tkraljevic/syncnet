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

// opisPocetaka ispiše početke sljedeće delte po vrijednosti
func opisPocetaka(p pocetciDelte) string {
	return fmt.Sprintf("redovni %s, popuna %s, popuna prva %v", opisPocetka(p.redovni), opisPocetka(p.popuna), p.popunaPrva)
}

// Počeci sljedeće delte: redovni dio i popuna nastavljaju svaki iza svojeg
// zadnjeg poslanog ključa, a nakon skraćene delte zamijene mjesta
func TestIduciPocetakSPopunom(t *testing.T) {
	r1, r2 := ledger.Version{NodeID: "cvor-a", VersionID: "h"}, ledger.Version{NodeID: "cvor-c", VersionID: "h"}
	p1, p2 := ledger.Version{NodeID: "cvor-a", VersionID: "b"}, ledger.Version{NodeID: "cvor-d", VersionID: "b"}
	plan := popunaDelte{kljucevi: map[string]popunaKljuca{"cvor-a": {granica: "g", broj: 1}, "cvor-d": {granica: "g", broj: 1}}}
	for _, c := range []struct {
		opis     string
		od       pocetciDelte
		plan     popunaDelte
		poslano  []ledger.Version
		skraceno bool
		zelim    pocetciDelte
	}{
		{"sve je stalo", pocetciDelte{redovni: new("cvor-a"), popuna: new("cvor-a"), popunaPrva: true}, plan, []ledger.Version{p1, r1}, false, pocetciDelte{}},
		{"rez u redovnom", pocetciDelte{popuna: new("cvor-a")}, plan, []ledger.Version{r1}, true, pocetciDelte{redovni: new("cvor-a"), popuna: new("cvor-a"), popunaPrva: true}},
		{"rez u redovnom bez popune", pocetciDelte{}, popunaDelte{}, []ledger.Version{r1}, true, pocetciDelte{redovni: new("cvor-a")}},
		{"rez u popuni iza redovnog", pocetciDelte{redovni: new("cvor-a")}, plan, []ledger.Version{r2, r1, p1}, true, pocetciDelte{popuna: new("cvor-a"), popunaPrva: true}},
		{"rez u popuni ispred redovnog", pocetciDelte{redovni: new("cvor-a"), popunaPrva: true}, plan, []ledger.Version{p1}, true, pocetciDelte{redovni: new("cvor-a"), popuna: new("cvor-a")}},
		{"popuna prva, a više je nema", pocetciDelte{popunaPrva: true}, popunaDelte{}, []ledger.Version{r1}, true, pocetciDelte{redovni: new("cvor-a")}},
		{"popuna samo od neispravnih", pocetciDelte{popunaPrva: true}, plan, []ledger.Version{r2}, true, pocetciDelte{redovni: new("cvor-c")}},
		{"rez u redovnom iza popune", pocetciDelte{popuna: new("cvor-a"), popunaPrva: true}, plan, []ledger.Version{p2, p1, r1}, true, pocetciDelte{redovni: new("cvor-a")}},
		{"rez iza autora bez imena", pocetciDelte{}, plan, []ledger.Version{{VersionID: "h"}}, true, pocetciDelte{redovni: new(""), popunaPrva: true}},
	} {
		if got := c.od.iduci(c.plan, c.poslano, c.skraceno); opisPocetaka(got) != opisPocetaka(c.zelim) {
			t.Errorf("%s: %s, želim %s", c.opis, opisPocetaka(got), opisPocetaka(c.zelim))
		}
	}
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
	return autor, upisiCekaju(t, a, kljuc, ime)
}

// probaKljuca je potpisana verzija u ključu granice k (autor ili
// autor|kanal)
func probaKljuca(t *testing.T, kljuc ed25519.PrivateKey, k, zapis string) ledger.Version {
	t.Helper()
	autor, kanal := ledger.SplitFrontierKey(k)
	v := potpisanaProbe(t, nil, autor, entitetProbe, zapis, `{"n":1}`)
	v.Channel = kanal
	var err error
	if v.Potpis, v.KljucAutora, err = syncnet.PotpisiVerziju(kljuc, Protocol, PodaciVerzije(v)); err != nil {
		t.Fatal(err)
	}
	return v
}

// upisiCekaju upiše u knjigu tri potpisane verzije ključa granice k i suzi
// poruku na jednu verziju
func upisiCekaju(t *testing.T, a *Service, kljuc ed25519.PrivateKey, k string) (cekaju []ledger.Version) {
	t.Helper()
	for i := range 3 {
		cekaju = append(cekaju, probaKljuca(t, kljuc, k, fmt.Sprint("n", i)))
	}
	if n, err := a.rec.Apply(ctxRub, cekaju); err != nil || n != len(cekaju) {
		t.Fatalf("priprema: %d, %v", n, err)
	}
	t.Cleanup(SuziDeltu(1))
	return cekaju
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
			if p := a.pocetakDelte(syncnet.PublicKeyString(b.javni())); p != (pocetciDelte{}) {
				t.Errorf("sve je poslano, a počeci su %s", opisPocetaka(p))
			}
		})
	}
}

// clanstvoURupi: posrednik odbije članstvo autora, a proslijedi noviju
// verziju istog ključa. Granica drugog čvora tako prijeđe preko članstva,
// pa mu ono može stići samo popunom rupe.
func clanstvoURupi(t *testing.T, a, b *Service, autor ed25519.PublicKey) (clanstvo string) {
	t.Helper()
	posrednik := rubniCvor(t, "laptop-drugi")
	posrednik.SetWantsAll(true)
	primiIzravno(t, a, posrednik)
	for range 2 {
		izjednaci(t, a, b)
		izjednaci(t, a, posrednik)
	}
	m, err := a.izdajClanstvo(ctxRub, "autor-novi", autor)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveMembership(ctxRub, m); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow(`SELECT max(version_id) FROM record_versions WHERE entity = 'memberships'`).Scan(&clanstvo); err != nil {
		t.Fatal(err)
	}
	if _, err := a.rec.Record(ctxRub, a.db, entitetProbe, "poslije", map[string]int{"n": 1}); err != nil {
		t.Fatal(err)
	}
	posrednik.Accept(func(v ledger.Version) bool { return v.VersionID != clanstvo })
	razgovaraj(t, posrednik, a)
	razgovaraj(t, b, posrednik)
	if imaVerziju(t, b, clanstvo) || rupeCvora(t, b)[a.node.ID].trazi.prazan() {
		t.Fatalf("priprema: članstvo nije u rupi: %+v", rupeCvora(t, b))
	}
	return clanstvo
}

// Članstvo je u rupi, a verzije koje ga čekaju same pune redovni dio
// poruke. Popuna mora doći na red između njih, u obje uloge, i kad drugi
// čvor uz to traži toliko rupa da mu treba više poruka.
func TestClanstvoURupiIzaVerzijaKojeCekaju(t *testing.T) {
	for _, c := range []struct {
		zoveA  bool
		trajno int
	}{{true, 0}, {false, 0}, {true, 2*najviseTrazenih - 1}, {false, 2*najviseTrazenih - 1}} {
		zoveA := c.zoveA
		t.Run(fmt.Sprintf("zove pošiljatelj %v, trajno traženih %d", zoveA, c.trajno), func(t *testing.T) {
			a := rubnaMreza(t, "cvor-a")
			a.SetWantsAll(true)
			b := primateljOd(t, a)
			autor, kljuc := noviKljuc(t)
			clanstvo := clanstvoURupi(t, a, b, autor)
			trajnoTrazi(t, b, c.trajno)
			cekaju := upisiCekaju(t, a, kljuc, "autor-novi")
			for range 12 {
				if zoveA {
					razgovaraj(t, a, b)
				} else {
					razgovaraj(t, b, a)
				}
			}
			if !imaVerziju(t, b, clanstvo) {
				t.Error("članstvo iz rupe nije stiglo")
			}
			for _, v := range cekaju {
				if !imaVerziju(t, b, v.VersionID) {
					t.Errorf("%s nije stigla", v.EntityID)
				}
			}
		})
	}
}

// cekajuURupi stavi tri verzije ključa granice k, koje čekaju članstvo, u
// rupu drugog čvora: novija verzija istog ključa već je kod oba, pa starije
// idu samo popunom
func cekajuURupi(t *testing.T, a, b *Service, kljuc ed25519.PrivateKey, k string) (cekaju []ledger.Version) {
	t.Helper()
	cekaju = upisiCekaju(t, a, kljuc, k)
	novija := probaKljuca(t, kljuc, k, "novija")
	for _, s := range []*Service{a, b} {
		if n, err := s.rec.Apply(ctxRub, []ledger.Version{novija}); err != nil || n != 1 {
			t.Fatalf("priprema: %d, %v", n, err)
		}
	}
	upisiRupuTrazi(t, b, k, raspon{Do: cekaju[2].VersionID})
	return cekaju
}

// I u popuni mogu biti verzije koje čekaju i same pune poruku. Ne smiju
// zadržati članstvo iz rupe u ključu iza svojeg, ni kad je takvih ključeva
// više, ni kad drugi čvor traži toliko rupa da mu treba više poruka: 8189
// trajnih stavi sva tri ključa u drugu poruku, a uz 8191 prvi je u drugoj,
// a ostala dva u trećoj. Popuna koja čeka zauvijek može biti i u prvoj.
func TestClanstvoURupiIzaPopuneKojaCeka(t *testing.T) {
	for _, c := range []struct {
		trajno int
		uPrvoj bool
	}{{0, false}, {najviseTrazenih - 3, false}, {najviseTrazenih, false}, {2*najviseTrazenih - 3, false},
		{2*najviseTrazenih - 1, false}, {2 * najviseTrazenih, false}, {0, true}, {2*najviseTrazenih - 4, true}} {
		for _, zoveA := range []bool{true, false} {
			t.Run(fmt.Sprintf("trajno traženih %d, čeka i u prvoj %v, zove pošiljatelj %v", c.trajno, c.uPrvoj, zoveA), func(t *testing.T) {
				a := rubnaMreza(t, "cvor-a")
				a.SetWantsAll(true)
				b := primateljOd(t, a)
				autor, kljuc := noviKljuc(t)
				clanstvo := clanstvoURupi(t, a, b, autor)
				trajnoTrazi(t, b, c.trajno)
				if c.uPrvoj {
					_, drugi := noviKljuc(t)
					cekajuURupi(t, a, b, drugi, "a-bez-clanstva")
				}
				cekaju := cekajuURupi(t, a, b, kljuc, "autor-novi")
				cekaju = append(cekaju, cekajuURupi(t, a, b, kljuc, "autor-novi|primjer/7/2026")...)
				zove, slusa := a, b
				if !zoveA {
					zove, slusa = b, a
				}
				razgovora := 0
				for ; razgovora < 40 && !imaVerziju(t, b, clanstvo); razgovora++ {
					razgovaraj(t, zove, slusa)
				}
				if !imaVerziju(t, b, clanstvo) {
					t.Fatalf("članstvo iz rupe nije stiglo ni nakon %d razgovora", razgovora)
				}
				t.Logf("članstvo je stiglo nakon %d razgovora", razgovora)
				for range 40 {
					razgovaraj(t, zove, slusa)
				}
				for _, v := range cekaju {
					if !imaVerziju(t, b, v.VersionID) {
						t.Errorf("%s (kanal %q) nije stigla", v.EntityID, v.Channel)
					}
				}
			})
		}
	}
}

// Popuna koja trajno čeka ne smije zadržati ni redovni dio
func TestRedovniDioUzPopunuKojaCeka(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	a.SetWantsAll(true)
	b := primateljOd(t, a)
	izjednaci(t, a, b)
	_, kljuc := noviKljuc(t)
	cekaju := cekajuURupi(t, a, b, kljuc, "autor-novi")
	stiglo := zaostatak(t, a, b, 3)
	for range 8 {
		razgovaraj(t, b, a)
	}
	if n := stiglo(); n != 3 {
		t.Errorf("stiglo %d od 3", n)
	}
	for _, v := range cekaju {
		if imaVerziju(t, b, v.VersionID) {
			t.Errorf("%s je u knjizi bez članstva autora", v.EntityID)
		}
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

// Poznato ograničenje iz napredak.go: kad verzije koje čekaju pune i redovni
// dio i popunu, dva razgovora zaredom ne donesu ništa i krug stane. Zaostatak
// iza njih tada stiže kroz više razmjena, ali stigne cijeli.
func TestZaostatakIzaObaDijelaKojiCekaju(t *testing.T) {
	for _, zoveA := range []bool{true, false} {
		t.Run(fmt.Sprintf("zove pošiljatelj %v", zoveA), func(t *testing.T) {
			par := clanovi(t, "cvor-a", "laptop-a")
			a, b := par[0], par[1]
			_, cekaju := cekaClanstvo(t, a, b)
			_, kljuc := noviKljuc(t)
			cekaju = append(cekaju, cekajuURupi(t, a, b, kljuc, "autor-u-rupi")...)
			stiglo := zaostatak(t, a, b, 6)
			zove, slusa := a, b
			if !zoveA {
				zove, slusa = b, a
			}
			razmjena := 0
			for ; razmjena < 12 && stiglo() < 6; razmjena++ {
				jednaRazmjena(t, zove, slusa)
			}
			t.Logf("stiglo %d od 6 nakon %d razmjena", stiglo(), razmjena)
			if n := stiglo(); n != 6 {
				t.Errorf("stiglo %d od 6 nakon %d razmjena", n, razmjena)
			}
			for _, v := range cekaju {
				if imaVerziju(t, b, v.VersionID) {
					t.Errorf("%s je u knjizi bez članstva autora", v.EntityID)
				}
			}
		})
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
