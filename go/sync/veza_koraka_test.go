package sync

// Veza dodatnog koraka razgovora, bez druge razmjene: ista lokalna mreža,
// mreže sučelja i ponavljanje razgovora zbog koraka.

import (
	"context"
	"net"
	"slices"
	"testing"

	"github.com/tkraljevic/syncnet/go"
)

// razgovorZa je razgovor čvora s drugom stranom koja javlja oznake njihove,
// na vezi zadanog puta, bez mreže
func razgovorZa(s *Service, put syncnet.Put, njihove ...string) *razgovorSCvorom {
	return &razgovorSCvorom{s: s, c: &syncnet.Conn{Put: put}, myWants: Wants{All: true},
		moja:   frontierMsg{Znanje: syncnet.Znanje{Mogucnosti: s.mojeMogucnosti()}},
		theirs: frontierMsg{Wants: &Wants{All: true}, Znanje: syncnet.Znanje{Mogucnosti: njihove}}}
}

// suceljaRacunala podmetne sučelja ovog računala za trajanje testa: svako
// sučelje je popis adresa s maskom (192.168.1.5/24)
func suceljaRacunala(t *testing.T, sucelja ...[]string) {
	t.Helper()
	var mreze [][]*net.IPNet
	for _, adrese := range sucelja {
		var m []*net.IPNet
		for _, a := range adrese {
			ip, n, err := net.ParseCIDR(a)
			if err != nil {
				t.Fatal(err)
			}
			n.IP = ip
			m = append(m, n)
		}
		mreze = append(mreze, m)
	}
	staro := mrezeSucelja
	mrezeSucelja = func() [][]*net.IPNet { return mreze }
	t.Cleanup(func() { mrezeSucelja = staro })
}

// Je li druga strana u istoj lokalnoj mreži, gleda se u oba smjera po
// sučelju koje nosi lokalnu adresu veze. Uz sučelja 192.168.1.5/24 i
// 10.20.0.5/16: s 192.168.1.5 na 10.1.2.3 nije, a na 192.168.1.20 jest; u
// 10.20.0.0/16 jest samo s 10.20.0.5, a ne s 192.168.1.5 (ruta ide drugim
// sučeljem); pronalaženje jest. Adresa ovog računala, Tailscale, link-local,
// tunel, adresa koja nije IP i sučelja koja se ne daju pročitati nisu.
func TestIstaLokalnaMreza(t *testing.T) {
	suceljaRacunala(t, []string{"192.168.1.5/24", "fe80::1/64"}, []string{"10.20.0.5/16"}, []string{"127.0.0.1/8"}, []string{"100.101.102.103/32"})
	s := rubniCvor(t, "laptop-a")
	kljuc := rubniCvor(t, "cvor-a").node.key
	for _, c := range []struct {
		lokalna, udaljena string
		put               syncnet.Put
		ista              bool
		opis              string
	}{
		{"192.168.1.5", "10.1.2.3:4710", syncnet.PutAdresa, false, "s 192.168.1.5 na 10.1.2.3"},
		{"192.168.1.5", "192.168.1.20:4710", syncnet.PutAdresa, true, "s 192.168.1.5 na 192.168.1.20"},
		{"192.168.1.5", "[::ffff:192.168.1.20]:4710", syncnet.PutAdresa, true, "s 192.168.1.5 na 192.168.1.20 (IPv6)"},
		{"::ffff:192.168.1.5", "192.168.1.20:4710", syncnet.PutAdresa, true, "s 192.168.1.5 (IPv6) na 192.168.1.20"},
		{"10.20.0.5", "10.20.3.4:4710", syncnet.PutAdresa, true, "u mreži drugog sučelja s njegove adrese"},
		{"192.168.1.5", "10.20.3.4:4710", syncnet.PutAdresa, false, "u mrežu drugog sučelja s adrese prvog"},
		{"192.168.7.1", "192.168.7.2:4710", syncnet.PutAdresa, false, "s adrese koja nije ni na jednom sučelju"},
		{"fe80::1", "[fe80::2]:4710", syncnet.PutAdresa, false, "link-local"},
		{"127.0.0.1", "127.0.0.1:4710", syncnet.PutAdresa, false, "s ovog računala na ovo računalo"},
		{"100.101.102.103", "192.168.1.20:4710", syncnet.PutAdresa, false, "s Tailscale adrese"},
		{"192.168.1.5", "100.101.102.104:4710", syncnet.PutAdresa, false, "na Tailscale adresu"},
		{"192.168.1.5", "p2p:x", syncnet.PutAdresa, false, "adresa koja nije IP"},
		{"10.0.0.1", "10.0.0.2:4710", syncnet.PutLAN, true, "pronalaženje"},
		{"192.168.1.5", "192.168.1.20:4710", syncnet.PutTailscale, false, "tailscale"},
		{"192.168.1.5", "192.168.1.20:4710", syncnet.PutKrozTunel, false, "tunel"},
	} {
		v := vezaIzMreze(t, s, kljuc, c.lokalna, c.udaljena)
		v.Put = c.put
		if got := istaLokalnaMreza(v); got != c.ista {
			t.Errorf("%s: ista lokalna mreža %v", c.opis, got)
		}
	}
	v := vezaIzMreze(t, s, kljuc, "192.168.1.5", "192.168.1.20:4710")
	v.Put = syncnet.PutAdresa
	mrezeSucelja = func() [][]*net.IPNet { return nil }
	if istaLokalnaMreza(v) {
		t.Error("bez sučelja veza je u istoj lokalnoj mreži")
	}
}

// Lokalna mreža po adresi druge strane: pronalaženje jest, privatna adresa
// jest, a dolazna veza s ovog računala nije, jer tako stiže i ono što
// posrednik na njemu prosljeđuje s interneta. Odlazna na ovo računalo jest.
func TestPutULokalnojMrezi(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	kljuc := rubniCvor(t, "cvor-a").node.key
	for _, c := range []struct {
		udaljena         string
		put              syncnet.Put
		odlazna, dolazna bool
	}{
		{"192.168.1.20:4710", syncnet.PutAdresa, true, true},
		{"203.0.113.7:4710", syncnet.PutAdresa, false, false},
		{"127.0.0.1:4710", syncnet.PutAdresa, true, false},
		{"[::1]:4710", syncnet.PutAdresa, true, false},
		{"[::ffff:127.0.0.1]:4710", syncnet.PutAdresa, true, false},
		{"203.0.113.7:4710", syncnet.PutLAN, true, true},
		{"192.168.1.20:4710", syncnet.PutTailscale, false, false},
		{"192.168.1.20:4710", syncnet.PutKrozTunel, false, false},
	} {
		v := vezaIzMreze(t, s, kljuc, "192.168.1.5", c.udaljena)
		v.Put = c.put
		for _, zvao := range []bool{true, false} {
			zelim := c.dolazna
			if zvao {
				zelim = c.odlazna
			}
			veza := vezaRazgovora{c: v, zvao: zvao}
			if got := veza.LokalnaMreza(); got != zelim || veza.Put() != c.put || veza.Pozivatelj() != zvao {
				t.Errorf("%s (%s), odlazna %v: lokalna mreža %v", c.udaljena, c.put, zvao, got)
			}
		}
	}
}

// Sučelja se čitaju iz sustava filtrom pronalaženja: petlja, koju svako
// računalo ima, nije lokalna mreža
func TestMrezeSucelja(t *testing.T) {
	petlja := net.ParseIP("127.0.0.1")
	if slices.ContainsFunc(mrezeSucelja(), func(m []*net.IPNet) bool {
		return slices.ContainsFunc(m, func(n *net.IPNet) bool { return n.Contains(petlja) })
	}) {
		t.Error("petlja je među mrežama lokalnih sučelja")
	}
}

// Ponavljanje zbog karte: najviše osam dodatnih razgovora u jednom krugu,
// a pun razgovor ponavlja se i dalje; greška krug prekida. Kartu ovdje
// zamjenjuje probni korak s ogradom od osam razgovora.
func TestPonavljanjeZbogKarteImaGranicu(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	prijava := probnaPrijava()
	prijava.NajviseDodatnih = 8
	if err := s.PrijaviKorak(prijava); err != nil {
		t.Fatal(err)
	}
	zbogKarte, ponovljeno := 0, 0
	for range 20 {
		s.josKoraka.Store("cvor-a", true)
		if !s.dalje("cvor-a", 0, 0, nil, &zbogKarte, new(napredakKruga)) {
			break
		}
		ponovljeno++
	}
	if ponovljeno != prijava.NajviseDodatnih {
		t.Errorf("zbog karte ponovljeno %d puta", ponovljeno)
	}
	s.josKoraka.Store("cvor-a", true)
	if !s.dalje("cvor-a", NajviseVerzijaPoRazmjeni, 0, nil, &zbogKarte, new(napredakKruga)) {
		t.Error("pun razgovor se ponavlja i nakon ograde karte")
	}
	if _, ima := s.josKoraka.Load("cvor-a"); ima {
		t.Error("zapis o karti nije potrošen")
	}
	if s.dalje("cvor-a", NajviseVerzijaPoRazmjeni, 0, context.Canceled, &zbogKarte, new(napredakKruga)) || s.dalje("cvor-a", 0, 0, nil, new(int), new(napredakKruga)) {
		t.Error("greška ili prazan razgovor ne ponavljaju se")
	}
	if _, _, krugova, err := s.razgovoriZaRedom(ctxRub, "nepoznat", make(chan struct{}, 1)); krugova != 1 || err == nil {
		t.Errorf("nepoznat čvor: %d razgovora, %v", krugova, err)
	}
}
