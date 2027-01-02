package sync

// Dva ključa pod istim imenom (ime_i_kljuc.go): prednost ima ključ koji je
// potvrdio ključ mreže, pri izboru iz knjige, na vratima i u provjeri
// potpisa autora. Obnova kroz primatelja, opoziv i zamjena računala novim
// istog imena rade kao i prije.

import (
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// dvaPodImenom: mreža s primateljem p (članstvo i ovlast vrijede), članom z
// kojeg je primio ključ mreže i drugim računalom x, kojem je p pod z-ovim
// imenom izdao članstvo s ranijim datumom. Od a članstvo x-a još nije
// stiglo nikome.
type dvaPodImenom struct {
	a, p, z, x *Service
	ovlast     syncnet.Ovlast
	mz, mx     syncnet.Membership
}

func novaDvaPodImenom(t *testing.T) dvaPodImenom {
	t.Helper()
	d := dvaPodImenom{a: rubnaMreza(t, "cvor-a")}
	sada := time.Now()
	d.p, d.ovlast, _ = primateljBezObnove(t, d.a, "ured-b", sada.Add(100*dan), sada.Add(400*dan))
	d.z, d.x = rubniCvor(t, "laptop-a"), rubniCvor(t, "laptop-drugi")
	d.mz = primiIzravno(t, d.a, d.z)
	d.mx = clanstvoPrimateljaOd(t, d.p, d.ovlast, d.z.node.ID, d.x.javni(), sada.Add(-200*dan))
	return d
}

// pokazuje je sadržaj certifikata računala s članstvom m
func pokazuje(t *testing.T, m syncnet.Membership) []byte {
	t.Helper()
	b, err := json.Marshal(vjerodajniceCvora{Clanstvo: &m})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// imaIme provjeri na računalu s da ime id pripada ključu k: razmjena traži
// taj ključ i vrata ga puštaju pod tim imenom
func imaIme(t *testing.T, s *Service, id string, k ed25519.PublicKey) {
	t.Helper()
	if dobio, err := s.kljucClana(ctxRub, id); err != nil || !dobio.Equal(k) {
		t.Errorf("%s: ime %s ima drugi ključ (%v)", s.node.ID, id, err)
	}
	if dobio, err := s.oznakaDokazanog(ctxRub, k, nil); err != nil || dobio != id {
		t.Errorf("%s: računalo kojem ime pripada vrata vide kao %q (%v)", s.node.ID, dobio, err)
	}
}

// Ime ostaje računalu koje je primio ključ mreže i kad članstvo primatelja
// pod tim imenom nosi raniji datum, u oba redoslijeda primanja, na trećem
// računalu, nakon ponovnog pokretanja i kad ga računalo pokaže na vratima
func TestImeOstajePrimljenomKljucemMreze(t *testing.T) {
	for ime, obrnuto := range map[string]bool{"primateljevo prvo": false, "mrežno prvo": true} {
		t.Run(ime, func(t *testing.T) {
			d := novaDvaPodImenom(t)
			h, c := rubniCvor(t, "posluzitelj-c"), rubniCvor(t, "stolno-d")
			primiIzravno(t, d.a, h)
			primiIzravno(t, d.a, c)
			sukobi := brojiDnevnik(t, "pod imenom laptop-a valjano članstvo imaju dva računala")
			redom := []syncnet.Membership{d.mx, d.mz}
			if obrnuto {
				slices.Reverse(redom)
			}
			for _, m := range redom {
				primiVerzijuClanstva(t, h, d.p.node.ID, d.z.node.ID, m, false)
			}
			sPovrsinom(h)
			sPovrsinom(c)
			razgovaraj(t, c, h)
			for _, s := range []*Service{h, c, ponovnoPokrenut(t, h)} {
				imaIme(t, s, d.z.node.ID, d.z.javni())
				if s.trusted(d.x.javni(), nil) || s.trusted(d.x.javni(), pokazuje(t, d.mx)) {
					t.Errorf("%s: vrata puštaju drugo računalo pod tim imenom", s.node.ID)
				}
			}
			if n, _ := sukobi.broj(); n != 3 { // jednom po računalu i pokretanju
				t.Errorf("sukob je u dnevniku %d puta", n)
			}
		})
	}
}

// Članstvo ključem mreže koje još nije stiglo knjigom vrijedi i kad ovaj čvor
// za to ime zna samo članstvo primatelja i zapis računala s drugim ključem.
// Obrnuto ne: članstvo primatelja ne uzima ime koje ovdje netko ima, pa ni
// ranijim datumom, a ime ovog računala nitko.
func TestPokazanoClanstvoKljucemMreze(t *testing.T) {
	d := novaDvaPodImenom(t)
	h := rubniCvor(t, "posluzitelj-c")
	primiIzravno(t, d.a, h)
	primiVerzijuClanstva(t, h, d.p.node.ID, d.z.node.ID, d.mx, false)
	imaIme(t, h, d.z.node.ID, d.x.javni())
	upisiPeer(t, h, d.z.node.ID, d.x.node.PublicKey())
	if id, err := h.oznakaDokazanog(ctxRub, d.z.javni(), pokazuje(t, d.mz)); err != nil || id != d.z.node.ID {
		t.Errorf("računalo koje je primio ključ mreže vrata vide kao %q (%v)", id, err)
	}
	// drugi primateljev ključ, s još ranijim datumom
	k := izmisljeniKljuc(t)
	ranije := clanstvoPrimateljaOd(t, d.p, d.ovlast, d.z.node.ID, k, time.Now().Add(-300*dan))
	if h.trusted(k, pokazuje(t, ranije)) {
		t.Error("vrata puštaju članstvo primatelja pod imenom koje ima drugi član")
	}
	// dok ključ mreže ima i drugo računalo tog imena, vrijedi prvo
	drugi := potpisanoClanstvo(t, d.a.network.Private(), d.z.node.ID, k, time.Now(), time.Now().Add(100*dan))
	primiVerzijuClanstva(t, h, d.a.node.ID, d.z.node.ID, d.mz, false)
	if h.trusted(k, pokazuje(t, drugi)) {
		t.Error("vrata puštaju i drugo računalo istog imena")
	}
	moje := potpisanoClanstvo(t, d.a.network.Private(), h.node.ID, k, time.Now().Add(-300*dan), time.Now().Add(90*dan))
	if h.trusted(k, pokazuje(t, moje)) {
		t.Error("vrata puštaju drugo računalo pod imenom ovog")
	}
	neispravan := d.mx
	neispravan.DeviceKey = "nije ključ"
	p, err := h.ucitajClanstva(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	if id := p.imePokazanog(ctxRub, neispravan); id != "" {
		t.Errorf("neispravan ključ ima ime %q", id)
	}
}

// upisiPeer upiše zapis računala id s ključem kljuc, kao da ga je poslao
// drugi član
func upisiPeer(t *testing.T, s *Service, id, kljuc string) {
	t.Helper()
	if _, err := s.db.Exec(`DELETE FROM peers WHERE node_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePeer(ctxRub, Peer{NodeID: id, Name: id, PublicKey: kljuc, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

// Red prednosti kad vrijede dva ključa: potvrđen ključem mreže sada, pa ikad
// (i kad ga je obnovio primatelj), pa prvo izdan. Opozvana potvrda se ne broji.
func TestRedPrednostiKljucaPodImenom(t *testing.T) {
	const ime = "stolno-d"
	a := rubnaMreza(t, "cvor-a")
	sada := time.Now()
	p, _, _ := primateljBezObnove(t, a, "ured-b", sada.Add(100*dan), sada.Add(400*dan))
	// ovlast dovoljno stara da njome izdano članstvo može prethoditi svima
	o := potpisanaOvlast(t, a.network.Private(), p.node.ID, p.javni(), sada.Add(-900*dan), sada.Add(400*dan))
	prvi, drugi := izmisljeniKljuc(t), izmisljeniKljuc(t)
	mrezno := func(k ed25519.PublicKey, od, do int) syncnet.Membership {
		return potpisanoClanstvo(t, a.network.Private(), ime, k, sada.Add(time.Duration(od)*dan), sada.Add(time.Duration(do)*dan))
	}
	primateljevo := func(k ed25519.PublicKey, od int) syncnet.Membership {
		return clanstvoPrimateljaOd(t, p, o, ime, k, sada.Add(time.Duration(od)*dan))
	}
	for naziv, sl := range map[string]struct {
		clanstva []syncnet.Membership
		ima      ed25519.PublicKey
	}{
		"obnovio ga primatelj, drugi je raniji": {[]syncnet.Membership{mrezno(prvi, -600, -200), primateljevo(prvi, -20), primateljevo(drugi, -300)}, prvi},
		"potvrda vrijedi samo drugom":           {[]syncnet.Membership{mrezno(prvi, -600, -200), primateljevo(prvi, -20), mrezno(drugi, -100, 200)}, drugi},
		"oba potvrđena, oba vrijede":            {[]syncnet.Membership{mrezno(drugi, -50, 200), mrezno(prvi, -100, 200)}, prvi},
		"prvom je potvrda obnovljena":           {[]syncnet.Membership{mrezno(prvi, -600, -200), mrezno(drugi, -250, 100), mrezno(prvi, -210, 150)}, prvi},
		"oba potvrđena prije, sad primateljeva": {[]syncnet.Membership{mrezno(drugi, -500, -200), mrezno(prvi, -600, -300), primateljevo(drugi, -90), primateljevo(prvi, -20)}, prvi},
		"oba samo primateljeva":                 {[]syncnet.Membership{primateljevo(drugi, -50), primateljevo(prvi, -100)}, prvi},
		"potvrđeni bez valjanog članstva":       {[]syncnet.Membership{mrezno(drugi, -600, -200), primateljevo(prvi, -20)}, prvi},
		"u pričuvi":                             {[]syncnet.Membership{mrezno(prvi, -400, -5), primateljevo(drugi, -395)}, prvi},
	} {
		for _, obrnuto := range []bool{false, true} {
			s := rubniCvor(t, "posluzitelj-c")
			primiIzravno(t, a, s)
			if obrnuto {
				slices.Reverse(sl.clanstva)
			}
			for _, m := range sl.clanstva {
				primiVerzijuClanstva(t, s, a.node.ID, ime, m, false)
			}
			if k, err := s.kljucClana(ctxRub, ime); err != nil || !k.Equal(sl.ima) {
				t.Errorf("%s (obrnuto %v): ime ima krivi ključ, %v", naziv, obrnuto, err)
			}
		}
	}
	// prvi je opozvan pa ponovno primljen: ispred njega je onaj tko je ime
	// dobio u međuvremenu
	s := rubniCvor(t, "posluzitelj-c")
	primiIzravno(t, a, s)
	for _, m := range []syncnet.Membership{mrezno(prvi, -300, 90), mrezno(drugi, -100, 200), mrezno(prvi, -50, 300)} {
		primiVerzijuClanstva(t, s, a.node.ID, ime, m, false)
	}
	primiOpoziv(t, s, opozivKljuca(a.network.Private(), ime, prvi, sada.Add(-150*dan)))
	if k, err := s.kljucClana(ctxRub, ime); err != nil || !k.Equal(drugi) {
		t.Errorf("nakon opoziva i ponovnog prijema ime ima krivi ključ, %v", err)
	}
}

// opozivKljuca je opoziv članstva potpisan ključem priv u trenutku kad
func opozivKljuca(priv ed25519.PrivateKey, id string, kljuc ed25519.PublicKey, kad time.Time) Opoziv {
	kad = kad.UTC().Truncate(time.Second)
	return Opoziv{Vrsta: OpozivClanstva, NodeID: id, PublicKey: syncnet.PublicKeyString(kljuc), IssuedAt: kad, OpozvanoAt: kad, Opozvao: "cvor-a"}.Potpisi(priv)
}

// primiOpoziv upiše opoziv računalu s, kao da je stigao razmjenom
func primiOpoziv(t *testing.T, s *Service, op Opoziv) {
	t.Helper()
	primiVerziju(t, s, EntityOpozivi, op.ID, op.Opozvao, false, op)
}

// Potpis autora: ključ koji je potvrdio ključ mreže vrijedi uvijek, a onaj
// koji je pod istim imenom primio samo primatelj dok to ime nije tuđe. Raniji
// ili budući datum ne pomaže, a zamijenjeno računalo ostaje vezano uz svoje
// stare zapise.
func TestPotpisPodTudjimImenom(t *testing.T) {
	const ime = "stolno-d"
	a := rubnaMreza(t, "cvor-a")
	sada := time.Now()
	p, _, _ := primateljBezObnove(t, a, "ured-b", sada.Add(100*dan), sada.Add(400*dan))
	o := potpisanaOvlast(t, a.network.Private(), p.node.ID, p.javni(), sada.Add(-900*dan), sada.Add(900*dan))
	kljuc, tudji := izmisljeniKljuc(t), izmisljeniKljuc(t)
	za := func(d int) time.Time { return sada.Add(time.Duration(d) * dan) }
	mrezno := func(k ed25519.PublicKey, od, do int) syncnet.Membership {
		return potpisanoClanstvo(t, a.network.Private(), ime, k, za(od), za(do))
	}
	primateljevo := func(k ed25519.PublicKey, od, dana int) syncnet.Membership {
		m, err := syncnet.AdmitAsOd(p.node.key, o, ime, k, za(od), time.Duration(dana)*dan)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	bezRoka := mrezno(tudji, -100, 0)
	bezRoka.ExpiresAt = time.Time{}
	type m = []syncnet.Membership
	for naziv, sl := range map[string]struct {
		clanstva m
		opozivi  []Opoziv
		vezan    bool
	}{
		"nema članstva":                      {m{mrezno(tudji, -100, 200)}, nil, false},
		"ključ mreže, isteklo":               {m{mrezno(kljuc, -600, -300), mrezno(tudji, -200, 100)}, nil, true},
		"ključ mreže, opozvano":              {m{mrezno(kljuc, -300, 90), mrezno(tudji, -200, 100)}, []Opoziv{opozivKljuca(a.network.Private(), ime, kljuc, za(-250))}, true},
		"samo primatelj":                     {m{primateljevo(kljuc, -600, 100)}, nil, true},
		"dva primateljeva":                   {m{primateljevo(kljuc, -90, 300), primateljevo(tudji, -100, 300)}, nil, true},
		"ime ima drugi":                      {m{primateljevo(kljuc, -50, 300), mrezno(tudji, -100, 200)}, nil, false},
		"raniji datum":                       {m{primateljevo(kljuc, -200, 300), mrezno(tudji, -100, 200)}, nil, false},
		"raniji datum i kratak rok":          {m{primateljevo(kljuc, -200, 1), mrezno(tudji, -100, 200)}, nil, false},
		"raniji datum i primateljev opoziv":  {m{primateljevo(kljuc, -200, 300), mrezno(tudji, -100, 200)}, []Opoziv{opozivKljuca(p.node.key, ime, kljuc, za(-150))}, false},
		"budući datum":                       {m{primateljevo(kljuc, 300, 100), mrezno(tudji, -100, 200)}, nil, false},
		"primatelj obnovio potvrđenog":       {m{primateljevo(kljuc, -30, 20), mrezno(tudji, -500, -100), primateljevo(tudji, -110, 300)}, nil, false},
		"u pričuvi potvrđenog":               {m{primateljevo(kljuc, -90, 50), mrezno(tudji, -500, -100)}, nil, false},
		"ime ima sada, potvrđeni je istekao": {m{primateljevo(kljuc, -150, 300), mrezno(tudji, -500, -100)}, nil, true},
		"imao ga nakon isteka potvrđenog":    {m{primateljevo(kljuc, -300, 20), mrezno(tudji, -800, -400), mrezno(tudji, -100, 200)}, nil, false},
		"opozvan pa zamijenjen novim":        {m{primateljevo(kljuc, -300, 350), mrezno(tudji, -100, 200)}, []Opoziv{opozivKljuca(a.network.Private(), ime, kljuc, za(-101))}, true},
		"opozvan tek poslije":                {m{primateljevo(kljuc, -300, 350), mrezno(tudji, -100, 200)}, []Opoziv{opozivKljuca(a.network.Private(), ime, kljuc, za(-50))}, false},
		"došao nakon opoziva potvrđenog":     {m{primateljevo(kljuc, -100, 20), mrezno(tudji, -300, 90)}, []Opoziv{opozivKljuca(a.network.Private(), ime, tudji, za(-150))}, true},
		"prije opoziva potvrđenog":           {m{primateljevo(kljuc, -200, 20), mrezno(tudji, -300, 90)}, []Opoziv{opozivKljuca(a.network.Private(), ime, tudji, za(-150)), opozivKljuca(a.network.Private(), ime, tudji, za(-120))}, false},
	} {
		s := rubniCvor(t, "posluzitelj-c")
		primiIzravno(t, a, s)
		for _, c := range sl.clanstva {
			primiVerzijuClanstva(t, s, a.node.ID, ime, c, false)
		}
		for _, op := range sl.opozivi {
			primiOpoziv(t, s, op)
		}
		if got := s.novaProvjeraPotpisa(ctxRub, nil, true).vezan(ime, syncnet.PublicKeyString(kljuc)); got != sl.vezan {
			t.Errorf("%s: vezan %v, a treba %v", naziv, got, sl.vezan)
		}
	}
	// članstvo bez roka drži ime dok se ne opozove
	pc := &poznataClanstva{s: a, mreza: a.network.Public}
	if kraj := pc.krajClanstva(ctxRub, bezRoka); !kraj.Equal(bezKraja) {
		t.Errorf("članstvo bez roka završava %v", kraj)
	}
}

// Kad se opozivi ne daju pročitati, ime se ne oslobađa
func TestPotpisPodImenomBezOpoziva(t *testing.T) {
	d := novaDvaPodImenom(t)
	primiOpoziv(t, d.a, opozivKljuca(d.a.network.Private(), d.z.node.ID, d.x.javni(), time.Now().Add(-100*dan)))
	p, err := d.a.ucitajClanstva(ctxRub)
	if err != nil {
		t.Fatal(err)
	}
	moja, tudja := []syncnet.Membership{d.mx}, []syncnet.Membership{d.mz}
	if !p.imaoIme(ctxRub, moja, tudja) {
		t.Fatal("opozvano prije nego što je ime dobilo drugo računalo, a ne vrijedi za stare zapise")
	}
	pokvariTablicu(t, d.a, "opozivi")
	if p.imaoIme(ctxRub, moja, tudja) {
		t.Error("bez popisa opoziva ime je slobodno")
	}
}

// Verzija pod imenom člana, potpisana ključem koji je pod tim imenom primio
// samo primatelj, čeka i ne ulazi u knjigu, ni kad je primatelju ovlast
// oduzeta. Članstvo i verzija stižu u istoj razmjeni, pa i preko trećeg
// računala. Ne broji se kao odbijena.
func TestVerzijaPodTudjimImenomCeka(t *testing.T) {
	d := novaDvaPodImenom(t)
	h, c := rubniCvor(t, "posluzitelj-c"), rubniCvor(t, "stolno-d")
	primiIzravno(t, d.a, h)
	primiIzravno(t, d.a, c)
	for _, s := range []*Service{d.a, h, c} {
		sPovrsinom(s)
	}
	if _, err := d.a.OpozoviOvlast(ctxRub, d.p.node.ID); err != nil {
		t.Fatal(err)
	}
	prava := potpisanaProbe(t, d.z.node.key, d.z.node.ID, entitetProbe, "z1", `{"broj":1}`)
	tudja := potpisanaProbe(t, d.x.node.key, d.z.node.ID, entitetProbe, "z2", `{"broj":2}`)
	primiVerzijuClanstva(t, d.a, d.p.node.ID, d.z.node.ID, d.mx, false)
	if _, err := d.a.rec.Apply(ctxRub, []ledger.Version{prava, tudja}); err != nil { // kao računalo sa starijim programom
		t.Fatal(err)
	}
	for range 2 {
		razgovaraj(t, h, d.a)
		razgovaraj(t, c, h)
	}
	for _, s := range []*Service{h, c} {
		if procitaniRedak(t, s, prava.VersionID) == nil {
			t.Errorf("%s nema verziju računala kojem ime pripada", s.node.ID)
		}
		if procitaniRedak(t, s, tudja.VersionID) != nil {
			t.Errorf("%s ima verziju drugog računala pod tim imenom", s.node.ID)
		}
		if z, err := s.Odbijeno(ctxRub, 1); err != nil || slices.ContainsFunc(z, func(o ZapisOdbijenog) bool { return o.Razlog == RazlogKrivPotpis }) {
			t.Errorf("%s broji verziju kao odbijenu: %+v %v", s.node.ID, z, err)
		}
	}
}

// Novo računalo dobije i zapise računala koje je primio primatelj, pa je
// opozvano i zamijenjeno novim istog imena, ključem mreže
func TestZapisiZamijenjenogRacunalaStizu(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	sada := time.Now()
	p, o, _ := primateljBezObnove(t, a, "ured-b", sada.Add(100*dan), sada.Add(400*dan))
	_, staro := noviKljuc(t)
	_, novo := noviKljuc(t)
	javni := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	const ime = "laptop-a"
	primiVerzijuClanstva(t, a, p.node.ID, ime, clanstvoPrimateljaOd(t, p, o, ime, javni(staro), sada.Add(-200*dan)), false)
	a.satOpoziva = func() time.Time { return sada.Add(-90 * dan) }
	if _, err := a.RevokeMembership(ctxRub, ime); err != nil {
		t.Fatal(err)
	}
	primiVerzijuClanstva(t, a, a.node.ID, ime, potpisanoClanstvo(t, a.network.Private(), ime, javni(novo), sada.Add(-89*dan), sada.Add(300*dan)), false)
	stara := potpisanaProbe(t, staro, ime, entitetProbe, "z1", `{"broj":1}`)
	nova := potpisanaProbe(t, novo, ime, entitetProbe, "z2", `{"broj":2}`)
	if _, err := a.rec.Apply(ctxRub, []ledger.Version{stara, nova}); err != nil {
		t.Fatal(err)
	}
	h := rubniCvor(t, "posluzitelj-c")
	primiIzravno(t, a, h)
	sPovrsinom(a)
	sPovrsinom(h)
	razgovaraj(t, h, a)
	razgovaraj(t, a, h)
	imaIme(t, h, ime, javni(novo))
	for _, v := range []ledger.Version{stara, nova} {
		if procitaniRedak(t, h, v.VersionID) == nil {
			t.Errorf("zapis %s nije stigao na novo računalo", v.EntityID)
		}
	}
}

// Računalo u certifikatu pokazuje članstvo ključem mreže dok mu traje rok, i
// kad ga je primatelj poslije obnovio; kad istekne, pokazuje obnovljeno
func TestPokazujeClanstvoKljucemMreze(t *testing.T) {
	a := rubnaMreza(t, "cvor-a")
	sada := time.Now()
	p, o, _ := primateljBezObnove(t, a, "ured-b", sada.Add(100*dan), sada.Add(400*dan))
	pokazano := func(s *Service) syncnet.Membership {
		var v vjerodajniceCvora
		if err := json.Unmarshal(s.vjerodajnice(), &v); err != nil || v.Clanstvo == nil {
			t.Fatalf("vjerodajnice: %+v %v", v, err)
		}
		return *v.Clanstvo
	}
	for ime, istice := range map[string]time.Time{"traje": sada.Add(10 * dan), "u pričuvi": sada.Add(-10 * dan)} {
		c := rubniCvor(t, "laptop-a")
		mrezno := potpisanoClanstvo(t, a.network.Private(), c.node.ID, c.javni(), sada.Add(-380*dan), istice)
		uMrezuS(t, a, c, mrezno)
		if m := pokazano(c); m.Signature != mrezno.Signature {
			t.Errorf("%s: jedino članstvo nije pokazano", ime)
		}
		obnova := clanstvoPrimateljaOd(t, p, o, c.node.ID, c.javni(), sada.Add(-dan))
		if err := c.saveMembership(ctxRub, obnova); err != nil {
			t.Fatal(err)
		}
		if m := pokazano(c); (m.Primatelj == nil) != (ime == "traje") {
			t.Errorf("%s: pokazano članstvo primatelja: %v", ime, m.Primatelj != nil)
		}
		if m := c.myMembership(ctxRub); m == nil || m.Signature != obnova.Signature {
			t.Errorf("%s: rok se ne računa po obnovi: %+v", ime, m)
		}
	}
	samotnjak := rubniCvor(t, "samotnjak")
	if vj := samotnjak.vjerodajnice(); vj != nil {
		t.Errorf("bez mreže: %s", vj)
	}
	bezClanstva := rubniCvor(t, "laptop-prazan")
	kljuc := syncnet.PublicNetwork("Probna mreža", a.network.Public)
	bezClanstva.network = &kljuc
	if vj := bezClanstva.vjerodajnice(); vj != nil {
		t.Errorf("bez članstva: %s", vj)
	}
}
