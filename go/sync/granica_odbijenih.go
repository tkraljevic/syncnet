package sync

// Granica odbijenih. Računalo koje ne drži
// stara očitanja (Accept, u programu repository.KeepVersion) primljena
// odbije prije upisa, pa mu se granica knjige ne pomakne. Druga strana mu
// ih je zato slala svakim razgovorom iznova, a ključ s 5000 takvih zaredom
// zapeo je zauvijek: ono iza njih nije stizalo nikad.
//
// Sad računalo za svako računalo koje mu šalje posebno pamti najveći
// version_id po ključu granice (ledger.FrontierKey) koji je od njega primilo
// i odbilo. Kad obje strane imaju oznaku granica-odbijenih/1, javi mu ga
// odmah iza granica (poruka granica-odbijenih), a ono slaže deltu od većega
// od dvoga: granice knjige i granice odbijenih.
//
// Zašto smije: za svaki ključ pošiljatelj šalje neprekinut niz svojih
// verzija iznad granice primatelja (ledger.Recorder.Delta i SinceByNode,
// redom nastanka; skraćenje reže samo kraj niza, a neispravne ne putuju).
// Svaku verziju iz niza primatelj je upisao ili odbio, pa do najveće
// odbijene nema ničega što bi htio, a nije dobio. To vrijedi samo za niz
// baš tog pošiljatelja, pa se granica vodi po pošiljatelju, po javnom
// ključu iz veze (ne po imenu, koje druga strana sama tvrdi). Zajednička
// granica sakrila bi verziju koju jedan pošiljatelj nije imao, a drugi bi
// je donio. I to vrijedi samo za niz koji je pošiljatelj imao kad je slao;
// verziju koju poslije dobije ispod granice (uvoz, rupa u nizu, ponovno
// praćenje obrisanog kanala) pokriva granica_nakon_uvoza.go.
//
// Granica odbijenih nikad ne ide u knjigu, u granicu koju ovo računalo
// šalje ni u deltu prema trećima: treće računalo dobiva sve kao i prije.
// Pošiljatelj je koristi samo za deltu tog razgovora i, ograđenu vlastitom
// granicom, za ploču (zapamtiDelte). Za deltu je poštuje najviše do onoga
// što je drugoj strani poslao od zadnjeg uvoza ili ponovnog pokretanja
// (preskok, granica_nakon_uvoza.go); ploča je i tada koristi cijelu.
//
// Pamti se samo u memoriji, pa je ponovno pokretanje zaboravi. Cijela se
// zaboravi i kad se promijeni što računalo drži ili prati: pravilo čuvanja
// (narastaj iz stanjePrihvata), pretplate, praćenje svega, brisanje kanala i
// zaboravljeno računalo. Zapis jednog pošiljatelja ne vrijedi ni kad taj
// više ne javlja oznaku, kad rub razdoblja ode unatrag (sat vraćen, kraj
// mjeseca), kad je sat vraćen iza nastanka zapisa i kad prođe
// najduljeOdbijene. Razgovor ne upisuje ništa kad se išta od toga dogodi
// usred njega (zapamtiOdbijene), a kad je usred njega ograda popustila, ne
// upisuje ni primljeno u ključevima koje je druga strana preskočila, a zapis
// od nje zaboravi (bezPreskocenog). Zaboraviti previše košta jedno ponovno
// slanje, a zaboraviti premalo gubi podatke.

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// kindGranicaOdbijenih je poruka granice odbijenih, odmah iza granica. Nije
// "odbijeno": to je odbijenica (razmjena.VrstaOdbijeno).
const kindGranicaOdbijenih = "granica-odbijenih"

// najduljeOdbijene je koliko zapis od jednog pošiljatelja vrijedi; zatim se
// izgradi iznova, uz jedno ponovno slanje. Ograničava samo koliko star zapis
// smije biti. Verziju koju pošiljatelj poslije dobije ispod granice ne
// vraća: kad u međuvremenu u istom ključu stigne novija, granica knjige
// prijeđe preko nje. Takve verzije pokriva granica_nakon_uvoza.go.
const najduljeOdbijene = 24 * time.Hour

// odbijeneMsg je poruka granice odbijenih: ključ granice → najveći
// version_id koji je pošiljatelj poruke odbio od primatelja. Šalje se i
// prazna, jer je druga strana čeka.
type odbijeneMsg struct {
	Granica map[string]string `json:"granica"`
}

// stanjeOgrade je ono o čemu ovisi što ograda prihvata (accept) odbija:
// narastaj pravila, koji se mijenja sa svakom promjenom pravila, i rub
// razdoblja, prije kojega se odbija (repository.StanjeOgradePovijesti)
type stanjeOgrade struct {
	narastaj uint64
	rub      time.Time
}

// odbijenoOd je granica odbijenih od jednog pošiljatelja
type odbijenoOd struct {
	ograda  stanjeOgrade // stanje ograde pri zadnjem upisu
	nastalo time.Time
	// broj je redni broj zapisa: po njemu razgovor zna da je zapis s
	// početka razgovora još isti (smijeUpisati)
	broj    uint64
	granica map[string]string
}

// pamcenjeOdbijenih je ono što je ovaj čvor odbio od drugih
type pamcenjeOdbijenih struct {
	mu sync.Mutex
	// zaborava raste sa svakim zaboravom svega: razgovor koji je počeo
	// prije zaborava ne upisuje ništa
	zaborava uint64
	zapisa   uint64                // broj zadnjeg novog zapisa (odbijenoOd.broj)
	odCvora  map[string]odbijenoOd // javni ključ pošiljatelja → odbijeno
}

// pocetakOdbijenih je ono što razgovor uzme prije prve poruke: s kim
// razgovara, dokle je zaborav stigao, stanje ograde, iz kojeg je zapisa
// (broj, 0 bez važećeg) i što drugoj strani javlja da je od nje odbio. Kad
// druga strana nema oznaku, moje se isprazni (razmijeniOdbijene), jer nije
// poslano. Za slanje uzme i narastaj uvoza i što je druga strana nakon
// uvoza dobila (granica_nakon_uvoza.go).
type pocetakOdbijenih struct {
	kljuc      string
	zaborava   uint64
	ograda     stanjeOgrade
	broj       uint64
	moje       map[string]string
	uvoz       uint64
	nakonUvoza nakonUvoza
}

// PostaviStanjePrihvata daje razmjeni stanje ograde prihvata (Accept), u
// programu repository.StanjeOgradePovijesti. Bez njega se granica odbijenih
// zaboravlja samo na promjene koje razmjena sama vidi.
func (s *Service) PostaviStanjePrihvata(fn func() (narastaj uint64, rub time.Time)) {
	s.stanjePrihvata = fn
}

// ogradaSada je stanje ograde prihvata sada
func (s *Service) ogradaSada() stanjeOgrade {
	if s.stanjePrihvata == nil {
		return stanjeOgrade{}
	}
	narastaj, rub := s.stanjePrihvata()
	return stanjeOgrade{narastaj: narastaj, rub: rub}
}

// sadOdbijenih je sat granice odbijenih. Zidni je, bez monotonog: monotoni
// sat na macOS-u stoji dok računalo spava, pa bi 24 sata (najduljeOdbijene)
// na laptopu koji noću spava trajala danima.
func (s *Service) sadOdbijenih() time.Time {
	if s.satOdbijenih != nil {
		return s.satOdbijenih()
	}
	return time.Now().Round(0)
}

// zaboraviOdbijene zaboravi sve što je ovaj čvor odbio od drugih. Zove se
// bez uvjeta, i kad radnja koja ga traži ne uspije.
func (s *Service) zaboraviOdbijene() {
	s.odbijene.mu.Lock()
	defer s.odbijene.mu.Unlock()
	s.odbijene.zaborava++
	s.odbijene.odCvora = nil
}

// zaboraviOdbijeneOd zaboravi što je ovaj čvor odbio od jednog pošiljatelja
func (s *Service) zaboraviOdbijeneOd(kljuc string) {
	s.odbijene.mu.Lock()
	defer s.odbijene.mu.Unlock()
	delete(s.odbijene.odCvora, kljuc)
}

// josOdbija javlja da bi ono što je ograda odbila u stanju o odbila i u
// stanju sada: pravilo je isto (narastaj), a rub razdoblja nije otišao
// unatrag (sat vraćen, AddDate na kraju mjeseca)
func (o stanjeOgrade) josOdbija(sada stanjeOgrade) bool {
	return o.narastaj == sada.narastaj && !sada.rub.Before(o.rub)
}

// vrijedi javlja da se zapisu još smije vjerovati: odbijeno bi i sada bilo
// odbijeno (josOdbija), a zapis nije stariji od najduljeOdbijene ni nastao
// iza sadašnjeg trenutka (sat vraćen). Prazan zapis ne vrijedi nikad.
func (z odbijenoOd) vrijedi(ograda stanjeOgrade, sad time.Time) bool {
	dob := sad.Sub(z.nastalo)
	return z.ograda.josOdbija(ograda) && dob >= 0 && dob < najduljeOdbijene
}

// odbijeneOd je dokle je zaborav stigao i važeći zapis odbijenih od
// pošiljatelja kljuc (bez njega prazan), oboje pod istom bravom: razgovor
// koji pročita granicu iz vremena prije zaborava ne smije poslije upisati
// novu. Granica zapisa je kopija.
func (s *Service) odbijeneOd(kljuc string, ograda stanjeOgrade, sad time.Time) (uint64, odbijenoOd) {
	s.odbijene.mu.Lock()
	defer s.odbijene.mu.Unlock()
	if z := s.odbijene.odCvora[kljuc]; z.vrijedi(ograda, sad) {
		z.granica = maps.Clone(z.granica)
		return s.odbijene.zaborava, z
	}
	return s.odbijene.zaborava, odbijenoOd{}
}

// pocetakOdbijenih uzme, prije prve poruke razgovora s pošiljateljem kljuc,
// stanje ograde, dokle je zaborav stigao i važeći zapis odbijenih od njega,
// a za slanje njemu narastaj uvoza (uvozNaPocetku). Drugoj strani ide samo
// ono iznad vlastite granice knjige (mine): ostalo ionako ne šalje.
func (s *Service) pocetakOdbijenih(kljuc string, mine map[string]string) pocetakOdbijenih {
	ograda := s.ogradaSada()
	zaborava, z := s.odbijeneOd(kljuc, ograda, s.sadOdbijenih())
	p := pocetakOdbijenih{kljuc: kljuc, zaborava: zaborava, ograda: ograda, broj: z.broj, moje: map[string]string{}}
	p.uvoz, p.nakonUvoza = s.uvozNaPocetku(kljuc)
	for k, v := range z.granica {
		if v > mine[k] {
			p.moje[k] = v
		}
	}
	return p
}

// zapamtiOdbijene upiše što je ovaj čvor u razgovoru odbio od pošiljatelja.
// Zove se tek kad je upis primljenog prošao (i kad nije bilo ničega za
// upis): kod zauzetog ili palog upisa zadržane verzije nisu u knjizi, pa ih
// granica ne smije pokriti. Kad ne smije (smijeUpisati), ne upisuje ništa,
// pa sljedeći razgovor donese sve. Rub se uzima sada, nakon svih odluka
// accepta, a vrijedi jer nije pao od početka razgovora. Ključeve zaboravi
// (u kojima čeka verzija, bezCekanja) najprije makne iz dosadašnjeg zapisa
// pošiljatelja, uvijek: zaboraviti je uvijek na sigurnu stranu.
func (s *Service) zapamtiOdbijene(p pocetakOdbijenih, odbijeno map[string]string, zaboravi ...string) {
	ograda, sad := s.ogradaSada(), s.sadOdbijenih()
	s.odbijene.mu.Lock()
	defer s.odbijene.mu.Unlock()
	if z, ima := s.odbijene.odCvora[p.kljuc]; ima {
		for _, k := range zaboravi {
			delete(z.granica, k)
		}
	}
	if len(odbijeno) == 0 || !p.smijeUpisati(&s.odbijene, ograda, sad) {
		return
	}
	s.odbijene.upisi(p.kljuc, ograda, sad, odbijeno)
}

// smijeUpisati javlja da razgovor na kraju smije upisati što je odbio: od
// početka razgovora ništa nije zaboravljeno, a ograda nije popustila
// (josOdbija), jer je accept možda sudio po drugom pravilu ili višem rubu.
// Kad je druga strana dobila granicu odbijenih (moje), preskočila je sve
// ispod nje, pa zapis s početka razgovora mora biti isti i još vrijediti.
// Inače bi novi zapis, izgrađen od onoga što je odbijeno iznad nje, pokrio
// i preskočeno. Zove se pod bravom.
func (p pocetakOdbijenih) smijeUpisati(o *pamcenjeOdbijenih, ograda stanjeOgrade, sad time.Time) bool {
	if o.zaborava != p.zaborava || !p.ograda.josOdbija(ograda) {
		return false
	}
	z := o.odCvora[p.kljuc]
	return len(p.moje) == 0 || z.broj == p.broj && z.vrijedi(ograda, sad)
}

// upisi spoji odbijeno u zapis pošiljatelja; zapis koji više ne vrijedi
// počinje iznova, s novim brojem. Zove se pod bravom.
func (o *pamcenjeOdbijenih) upisi(kljuc string, ograda stanjeOgrade, sad time.Time, odbijeno map[string]string) {
	z := o.odCvora[kljuc]
	if !z.vrijedi(ograda, sad) {
		o.zapisa++
		z = odbijenoOd{nastalo: sad, broj: o.zapisa}
	}
	z.ograda = ograda
	z.granica = spojiGranice(z.granica, odbijeno)
	if o.odCvora == nil {
		o.odCvora = map[string]odbijenoOd{}
	}
	o.odCvora[kljuc] = z
}

// odbaci zapamti verziju koju je odbila ograda prihvata u kanalu koji ovaj
// čvor prati (zaUpis) ili koja ne ulazi nikad (preskociNeispravne).
// Neispravna (ledger.Neispravnost) ne ulazi, jer se na njezinu oznaku ne
// može osloniti; iznimka je ona kojoj ne valja samo vrijeme nastanka.
func (r *razgovorSCvorom) odbaci(v ledger.Version) {
	if zasto := ledger.Neispravnost(v); zasto != nil && !errors.Is(zasto, ledger.ErrVrijemeIzvan) {
		return
	}
	if r.odbijeno == nil {
		r.odbijeno = map[string]string{}
	}
	k := ledger.FrontierKey(v.NodeID, v.Channel)
	r.odbijeno[k] = max(r.odbijeno[k], v.VersionID)
	r.zapamtiBaceno(k, v.VersionID)
}

// bezPreskocenog makne iz upisa verzije u ključevima u kojima je druga
// strana preskočila ono ispod granice odbijenih (moje), kad je ograda
// prihvata od početka razgovora popustila: pravilo čuvanja prošireno (npr.
// zapraćena letva) ili rub otišao unatrag. Preskočeno ovaj čvor sad možda
// drži, a novija verzija istog ključa pomaknula bi granicu knjige preko
// njega, pa ne bi stiglo nikad. Ovako ključ ostane gdje je bio, a sljedeći
// razgovor donese i preskočeno i maknuto. Razgovor tada ne pamti ni što je
// odbio: da ograda do kraja razgovora opet ne stegne (rub natrag naprijed),
// zapis bi pokrio i maknuto. Zaboravi i dosadašnji zapis od tog
// pošiljatelja: pošiljatelj je granicu možda zanemario
// (granica_nakon_uvoza.go) i maknuto poslao, pa misli da je stiglo
// (zapamtiUvoz), a zapis koji opet vrijedi (rub opet stigne) sakrio bi ga.
// Ograda se čita nakon svih odluka accepta (zaUpis).
func (r *razgovorSCvorom) bezPreskocenog(wanted []ledger.Version) []ledger.Version {
	if len(r.odbijene.moje) == 0 || r.odbijene.ograda.josOdbija(r.s.ogradaSada()) {
		return wanted
	}
	r.odbijeno = nil
	r.preskoceni = r.odbijene.moje
	r.s.zaboraviOdbijeneOd(r.odbijene.kljuc)
	out := make([]ledger.Version, 0, len(wanted))
	for _, v := range wanted {
		if _, preskoceno := r.odbijene.moje[ledger.FrontierKey(v.NodeID, v.Channel)]; !preskoceno {
			out = append(out, v)
		}
	}
	return out
}

// razmijeniOdbijene: kad obje strane imaju oznaku granica-odbijenih/1
// (Dogovor nad živim granicama, pa obje odluče isto), svaka javi dokle je
// odbila ono što joj je druga poslala, redom uloge. Bez oznake druga strana
// ne dobije ništa i razgovor ide bajt po bajt kao prije, a ovaj čvor
// zaboravi što je od nje odbio i zapamti iznova iz njezine delte; granica
// odbijenih tada nije poslana, pa je razgovor ne pamti (moje).
func (r *razgovorSCvorom) razmijeniOdbijene() error {
	if syncnet.Dogovor(r.moja.Mogucnosti, r.theirs.Mogucnosti)[syncnet.ImeGranicaOdbijenih] != 1 {
		r.s.zaboraviOdbijeneOd(r.odbijene.kljuc)
		r.odbijene.moje = nil
		return nil
	}
	return r.redom(
		func() error { return r.posalji(kindGranicaOdbijenih, odbijeneMsg{Granica: r.odbijene.moje}) },
		r.primiOdbijene,
	)
}

// primiOdbijene prima granicu odbijenih druge strane. Druga vrsta poruke je
// greška, kao u ocekuj. Pokvaren sadržaj nije: zanemari se i šalje se sve,
// kao bez oznake, jer djelomično pročitanoj granici ne može se vjerovati
// (ocekujIliNista).
func (r *razgovorSCvorom) primiOdbijene() error {
	stigla, err := ocekujIliNista[odbijeneMsg](r, kindGranicaOdbijenih)
	r.njihoveOdbijene = stigla.Granica
	return err
}

// granicaZaDeltu je tuđa granica po kojoj se slaže delta: po ključu veće od
// granice knjige druge strane i onoga što je javila da je od ovog čvora
// odbila, a nakon uvoza najviše do onoga što je otada dobila (preskok).
// Zapamćena tuđa granica (theirs) se ovdje ne mijenja: do zapamtiDelte
// ostaje granica knjige druge strane.
func (r *razgovorSCvorom) granicaZaDeltu() frontierMsg {
	g := r.theirs
	g.Frontier = spojiGranice(r.theirs.Frontier, r.odbijene.preskok(r.njihoveOdbijene))
	return g
}

// spojiGranice je granica u kojoj je svaki ključ veći od dviju vrijednosti;
// bez dodanoga vraća istu granicu
func spojiGranice(granica, dodano map[string]string) map[string]string {
	if len(dodano) == 0 {
		return granica
	}
	out := make(map[string]string, len(granica)+len(dodano))
	maps.Copy(out, granica)
	for k, v := range dodano {
		out[k] = max(out[k], v)
	}
	return out
}

// doVlastite je tuđa granica odbijenih ograđena vlastitom granicom knjige:
// ključ koji ovaj čvor nema otpada, a ostali idu najviše do njegove najveće
// verzije. Ploča pošiljatelja tako ne misli da druga strana ima verzije koje
// je odbila od trećega, a ovaj čvor ih nema.
func doVlastite(odbijene, vlastita map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range odbijene {
		if m, ok := vlastita[k]; ok {
			out[k] = min(v, m)
		}
	}
	return out
}

// PrimaJos je „prima se još” na pločici razmjene: zna li drugo računalo za
// verzije koje ovaj čvor nema, a prati ih. Broje se samo ključevi njegove
// zapamćene granice u kanalima koje ovaj čvor prati (zajednički uvijek),
// veći od vlastite granice knjige i od onoga što je ovaj čvor od njega
// odbio. Kanal koji se ne prati ne broji se, jer ga druga strana ni ne
// šalje, a odbijeno ne, jer bi stiglo samo da se opet odbije. Vlastita
// granica i pretplate čitaju se jednom za cijelu pločicu; kad se ne daju
// pročitati, broji se sve, kao prije granice odbijenih.
func (s *Service) PrimaJos(ctx context.Context) func(PeerStatus) bool {
	moja, _ := s.rec.Frontier(ctx)
	wants, err := s.CurrentWants(ctx)
	prati := s.wantsFunc(ctx, &wants)
	if err != nil {
		prati = nil
	}
	ograda, sad := s.ogradaSada(), s.sadOdbijenih()
	return func(ps PeerStatus) bool {
		_, odbijene := s.odbijeneOd(ps.PublicKey, ograda, sad)
		return josPrima(ps.State.Frontier, moja, odbijene.granica, prati)
	}
}

// josPrima: neki ključ tuđe granice u kanalu koji se prati (prati nil: svi)
// veći je od vlastite granice i od granice odbijenih
func josPrima(njihova, moja, odbijene map[string]string, prati func(string) bool) bool {
	for k, v := range njihova {
		_, kanal := ledger.SplitFrontierKey(k)
		if (prati == nil || prati(kanal)) && v > max(moja[k], odbijene[k]) {
			return true
		}
	}
	return false
}
