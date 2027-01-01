package sync

// Zapis odbijenih i djelomično razumljenih poruka razmjene:
// koliko je čega bilo po danu, vrsti, putu, razlogu i računalu, bez
// sadržaja zapisa i bez adresa, u lokalnoj tablici razmjena_odbijeno, 30
// dana. Detalj je na stranici Sinkronizacija (Odbijeno), a na pločicu
// razmjene idu samo kvarovi koji se sami ne poprave (KvaroviRazmjene).

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Vrste zapisa odbijenog
const (
	// VrstaVrata: vrata razmjene nisu pustila vezu (razmjena.RazlogVrata)
	VrstaVrata = "vrata"
	// VrstaOdbiliSmo: ovo računalo je odbilo razmjenu s drugim
	VrstaOdbiliSmo = "odbili-smo"
	// VrstaOdbiliSu: drugo računalo je odbilo razmjenu s ovim
	VrstaOdbiliSu = "odbili-su"
	// VrstaDjelomicno: stiglo je nešto što ovaj program ne razumije
	VrstaDjelomicno = "djelomicno"
	// VrstaVerzija: primljena verzija nije upisana u knjigu
	VrstaVerzija = "verzija"
	// VrstaUKnjizi: verzija je u knjizi, a ne šalje se drugima. Ne piše se u
	// zapis: to je stanje knjige, pa u popisu uvijek nosi današnji dan
	VrstaUKnjizi = "u-knjizi"
)

// Putovi vrata u zapisu
const (
	PutVrataPort  = "port"
	PutVrataTunel = "tunel"
	PutVrataWeb   = "web" // QUIC WEB synca
)

// Razlozi izvan razmjena.RazlogVrata: odbijenica po kodu, oznaka mogućnosti
// i zapis koji program ne razumije. Uz zadnja tri ide i ime.
const (
	RazlogUpisZauzet        = "upis-zauzet"
	RazlogBezTailscalea     = "bez-tailscalea"
	RazlogOznaka            = "oznaka"
	RazlogNepoznatZapis     = "nepoznat-zapis"
	RazlogNovijaShema       = "novija-shema"
	RazlogKrivPotpis        = "kriv-potpis"
	RazlogVrijemeIzvan      = "vrijeme-izvan" // vrijeme nastanka se ne da upisati ni pročitati
	RazlogZapisIspred       = "zapis-ispred"  // vrijeme u sadržaju daleko je ispred vremena u oznaci
	RazlogPrevelikaPoruka   = "prevelika-poruka"
	cuvajOdbijenoDana       = 30
	kvaroviOdbijenogUnatrag = 24 * time.Hour
)

// ZapisOdbijenog je jedan redak zapisa: zbroj jednog dana
type ZapisOdbijenog struct {
	Dan, Vrsta, Put, Razlog, Racunalo string
	Broj                              int
	Zadnje                            time.Time
}

// zabiljeziOdbijeno doda jedan događaj u zbroj dana i jednom na dan
// obriše retke starije od 30 dana. Zapis je pomoćni, pa greška baze ide
// samo u dnevnik.
func (s *Service) zabiljeziOdbijeno(ctx context.Context, vrsta, put, razlog, racunalo string) {
	s.zabiljeziOdbijenoBroj(ctx, vrsta, put, razlog, racunalo, 1)
}

// zabiljeziOdbijenoBroj doda broj događaja odjednom (npr. sve verzije s
// krivim potpisom iz jedne poruke)
func (s *Service) zabiljeziOdbijenoBroj(ctx context.Context, vrsta, put, razlog, racunalo string, broj int) {
	sada := time.Now().UTC()
	if err := s.dodajOdbijeno(ctx, vrsta, put, razlog, racunalo, broj, sada); err != nil {
		log.Printf("razmjena: zapis odbijenog nije spremljen: %v", err)
	}
}

// dodajOdbijeno doda broj događaja u zbroj dana kad je bio zadnji
func (s *Service) dodajOdbijeno(ctx context.Context, vrsta, put, razlog, racunalo string, broj int, zadnje time.Time) error {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO razmjena_odbijeno (dan, vrsta, put, razlog, racunalo, broj, zadnje)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (dan, vrsta, put, razlog, racunalo) DO UPDATE SET broj = broj + excluded.broj, zadnje = excluded.zadnje`,
		zadnje.Format(time.DateOnly), vrsta, put, razlog, racunalo, broj, zadnje); err != nil {
		return err
	}
	s.ocistiOdbijeno(ctx, zadnje)
	return nil
}

// ocistiOdbijeno briše retke starije od 30 dana, najviše jednom na dan
func (s *Service) ocistiOdbijeno(ctx context.Context, sada time.Time) {
	dan := sada.Format(time.DateOnly)
	if prije, _ := s.odbijenoOcisceno.Swap(dan).(string); prije == dan {
		return
	}
	granica := sada.AddDate(0, 0, -cuvajOdbijenoDana).Format(time.DateOnly)
	if _, err := s.db.ExecContext(ctx, `DELETE FROM razmjena_odbijeno WHERE dan < ?`, granica); err != nil {
		log.Printf("razmjena: stari zapis odbijenog nije obrisan: %v", err)
	}
}

// naVratima je ono što ograda vrata radi kad ne pusti vezu: broji razlog i
// računalo s tim ključem, kad ga ovaj čvor zna. Vezu odbijenu na vratima
// može poslati bilo tko, pa vrata ne čekaju bazu (zbrojVrata).
func (s *Service) naVratima(put string) func(syncnet.RazlogVrata, ed25519.PublicKey) {
	return func(r syncnet.RazlogVrata, kljuc ed25519.PublicKey) {
		if s.vrataOdbila.dodaj(odbijenoNaVratima{put, string(r), s.imeKljuca(kljuc)}) {
			go s.upisujVrata()
		}
	}
}

// razmakUpisaVrata je najmanji razmak dvaju upisa odbijenih na vratima
const razmakUpisaVrata = 5 * time.Second

// odbijenoNaVratima je ono po čemu se odbijene veze zbrajaju
type odbijenoNaVratima struct{ put, razlog, racunalo string }

// brojVeza je koliko je veza odbijeno i kad zadnja
type brojVeza struct {
	broj   int
	zadnje time.Time
}

// zbrojVrata su veze odbijene na vratima koje još nisu u bazi. Prva se
// upiše odmah, a ostale kao zbroj, najviše jednom u razmakUpisaVrata.
// Pregled (Odbijeno) im doda one koje čekaju. Što čeka u trenutku gašenja
// programa, izgubi se.
type zbrojVrata struct {
	mu    sync.Mutex
	broj  map[odbijenoNaVratima]brojVeza
	tece  bool       // upisujVrata radi
	upisi sync.Mutex // jedan redak odjednom: tko čita, pričeka redak koji se upisuje
}

// dodaj broji jednu vezu i javlja treba li pokrenuti upis
func (z *zbrojVrata) dodaj(o odbijenoNaVratima) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.pribroji(o, brojVeza{1, time.Now().UTC()})
	prvi := !z.tece
	z.tece = true
	return prvi
}

// pribroji doda veze u zbroj; poziva se pod mu
func (z *zbrojVrata) pribroji(o odbijenoNaVratima, b brojVeza) {
	if z.broj == nil {
		z.broj = map[odbijenoNaVratima]brojVeza{}
	}
	ima := z.broj[o]
	if ima.zadnje.After(b.zadnje) {
		b.zadnje = ima.zadnje
	}
	z.broj[o] = brojVeza{ima.broj + b.broj, b.zadnje}
}

// cekaju je preslika onoga što još nije upisano
func (z *zbrojVrata) cekaju() map[odbijenoNaVratima]brojVeza {
	z.mu.Lock()
	defer z.mu.Unlock()
	return maps.Clone(z.broj)
}

// uzmi vadi zbroj jednog retka da ga se upiše
func (z *zbrojVrata) uzmi(o odbijenoNaVratima) brojVeza {
	z.mu.Lock()
	defer z.mu.Unlock()
	b := z.broj[o]
	delete(z.broj, o)
	return b
}

// vrati vraća zbroj koji se nije dao upisati
func (z *zbrojVrata) vrati(o odbijenoNaVratima, b brojVeza) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.pribroji(o, b)
}

// gotovo javlja da upis staje: nema više što upisati, ili zadnji nije
// uspio. Tada iduća odbijena veza pokreće nov upis svega što čeka.
func (z *zbrojVrata) gotovo(uspio bool) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.tece = uspio && len(z.broj) > 0
	return !z.tece
}

// upisujVrata upiše odbijene na vratima, a nakon razmaka opet, dok ih ima.
// Razmak čeka odgođeni poziv, a ne gorutina, pa između upisa ništa ne radi.
func (s *Service) upisujVrata() {
	uspio := s.upisiVrata(context.Background())
	time.AfterFunc(razmakUpisaVrata, func() {
		if !s.vrataOdbila.gotovo(uspio) {
			s.upisujVrata()
		}
	})
}

// upisiVrata upiše odbijene na vratima koje još nisu u bazi. Kad se redak
// ne da upisati, stane, a sve što nije upisano i dalje čeka.
func (s *Service) upisiVrata(ctx context.Context) bool {
	for o := range s.vrataOdbila.cekaju() {
		if err := s.upisiRedakVrata(ctx, o); err != nil {
			ceka := 0
			for _, b := range s.vrataOdbila.cekaju() {
				ceka += b.broj
			}
			log.Printf("razmjena: zapis odbijenog nije spremljen, broj veza koje čekaju upis: %d: %v", ceka, err)
			return false
		}
	}
	return true
}

func (s *Service) upisiRedakVrata(ctx context.Context, o odbijenoNaVratima) error {
	z := &s.vrataOdbila
	z.upisi.Lock()
	defer z.upisi.Unlock()
	b := z.uzmi(o)
	err := s.dodajOdbijeno(ctx, VrstaVrata, o.put, o.razlog, o.racunalo, b.broj, b.zadnje)
	if err != nil {
		z.vrati(o, b)
	}
	return err
}

// imeKljuca je oznaka računala koje ovaj čvor zna pod tim ključem; "" za
// nepoznat ključ ili kad ga nema
func (s *Service) imeKljuca(kljuc ed25519.PublicKey) string {
	if kljuc == nil {
		return ""
	}
	ime, _ := imeSKljucem(s.db, syncnet.PublicKeyString(kljuc)) // nepoznat ključ ostaje bez imena
	return ime
}

// odbiliSmo zapiše razmjenu koju je ovo računalo odbilo
func (s *Service) odbiliSmo(razlog string, kljuc ed25519.PublicKey) {
	s.zabiljeziOdbijeno(context.Background(), VrstaOdbiliSmo, "", razlog, s.imeKljuca(kljuc))
}

// zabiljeziIshod upisuje ono što je razmjena s računalom rekla: odbijenicu
// druge strane i oznake mogućnosti koje ovaj program ne zna
func (s *Service) zabiljeziIshod(ctx context.Context, peer *Peer, o syncOutcome) {
	var odbijena odbijenaRazmjena
	if errors.As(o.err, &odbijena) {
		s.zabiljeziOdbijeno(ctx, VrstaOdbiliSu, "", razlogKoda(odbijena.kod), peer.NodeID)
		if odbijena.kod == syncnet.KodPrevelikaPoruka {
			log.Printf("razmjena: računalo %s odbilo je poruku ovog čvora: %s", peer.NodeID, odbijena.razlog) // ime čvora, kao u dnevniku druge strane
		}
	}
	for _, oznaka := range s.oznakeZaZapis(ctx, peer.NodeID, syncnet.NepoznateOznakeUz(o.znanje.OciscenoUz(s.prednost(), nil).Mogucnosti, s.znam())) {
		s.zabiljeziOdbijeno(ctx, VrstaDjelomicno, "", RazlogOznaka+" "+oznaka, peer.NodeID)
	}
}

// najviseOznakaDnevno je koliko različitih nepoznatih oznaka jedno računalo
// dobije u zapisu odbijenog u jednom danu
const najviseOznakaDnevno = 32

// oznakeZaZapis su od nepoznatih oznaka one koje idu u zapis odbijenog:
// već zapisane danas i nove dok računalo danas nema najviseOznakaDnevno
// redaka oznaka. Kad se zapis ne da pročitati, ne ide nijedna.
func (s *Service) oznakeZaZapis(ctx context.Context, racunalo string, oznake []string) []string {
	if len(oznake) == 0 {
		return nil
	}
	zapisane, err := s.zapisaneOznake(ctx, racunalo)
	if err != nil {
		return nil
	}
	var out []string
	mjesta := najviseOznakaDnevno - len(zapisane)
	for _, o := range oznake {
		switch {
		case zapisane[RazlogOznaka+" "+o]:
			out = append(out, o)
		case mjesta > 0:
			out = append(out, o)
			mjesta--
		}
	}
	return out
}

// zapisaneOznake su razlozi oznaka koje računalo danas već ima u zapisu
func (s *Service) zapisaneOznake(ctx context.Context, racunalo string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT razlog FROM razmjena_odbijeno WHERE dan = ? AND vrsta = ? AND racunalo = ? AND razlog LIKE ?`,
		time.Now().UTC().Format(time.DateOnly), VrstaDjelomicno, racunalo, RazlogOznaka+" %")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var r string
		if rows.Scan(&r) == nil { // razlog je uvijek tekst
			out[r] = true
		}
	}
	return out, rows.Err()
}

// razlogKoda je razlog odbijenice u zapisu; nepoznat kod ostaje broj
func razlogKoda(kod syncnet.KodRazloga) string {
	switch kod {
	case syncnet.KodZauzet:
		return string(syncnet.VrataZauzeto)
	case syncnet.KodNijeClan:
		return string(syncnet.VrataNijeClan)
	case syncnet.KodUpisZauzet:
		return RazlogUpisZauzet
	case syncnet.KodBezTailscalea:
		return RazlogBezTailscalea
	case syncnet.KodPrevelikaPoruka:
		return RazlogPrevelikaPoruka
	}
	return fmt.Sprintf("kod 0x%04x", uint64(kod))
}

// PratiNovosti: ono što ovaj program u knjizi ne razumije (nepoznat zapis,
// novija shema) ide u dnevnik i u zapis odbijenog
func (s *Service) PratiNovosti(r *ledger.Recorder) {
	r.NaNovost(pracenjeNovosti{s, r}.novost)
}

// pracenjeNovosti javlja novost knjige r s imenom aplikacije te knjige
type pracenjeNovosti struct {
	s *Service
	r *ledger.Recorder
}

func (p pracenjeNovosti) novost(n ledger.Novost) { p.s.novost(n, p.r.ImeAplikacije()) }

// novost zapiše novost u dnevnik, s imenom aplikacije koju treba nadograditi
func (s *Service) novost(n ledger.Novost, program string) {
	log.Printf("razmjena: %s — nadogradi %s", n, program)
	razlog := RazlogNovijaShema
	if n.Nepoznat {
		razlog = RazlogNepoznatZapis
	}
	s.zabiljeziOdbijeno(context.Background(), VrstaDjelomicno, "", razlog+" "+n.Entity, "")
}

// Odbijeno je zapis zadnjih dana, od najnovijeg dana, u danu od najčešćeg.
// Broji i veze odbijene na vratima koje još čekaju upis, i verzije s
// nečitljivim vremenom koje su u knjizi (VrstaUKnjizi, pripremiNecitljive), a
// sam ne piše.
func (s *Service) Odbijeno(ctx context.Context, dana int) ([]ZapisOdbijenog, error) {
	s.vrataOdbila.upisi.Lock()
	defer s.vrataOdbila.upisi.Unlock()
	sada := time.Now().UTC()
	od := sada.AddDate(0, 0, 1-dana).Format(time.DateOnly)
	rows, err := s.db.QueryContext(ctx, `SELECT dan, vrsta, put, razlog, racunalo, broj, zadnje
		FROM razmjena_odbijeno WHERE dan >= ?`, od)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ZapisOdbijenog
	for rows.Next() {
		var z ZapisOdbijenog
		if err := rows.Scan(&z.Dan, &z.Vrsta, &z.Put, &z.Razlog, &z.Racunalo, &z.Broj, &z.Zadnje); err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for o, b := range s.vrataOdbila.cekaju() {
		out = uzZapis(out, ZapisOdbijenog{b.zadnje.Format(time.DateOnly), VrstaVrata, o.put, o.razlog, o.racunalo, b.broj, b.zadnje}, od)
	}
	if n := int(s.necitljivih.Load()); n > 0 {
		out = append(out, ZapisOdbijenog{sada.Format(time.DateOnly), VrstaUKnjizi, "", RazlogVrijemeIzvan, "", n, sada})
	}
	slices.SortFunc(out, func(a, b ZapisOdbijenog) int {
		return cmp.Or(cmp.Compare(b.Dan, a.Dan), cmp.Compare(b.Broj, a.Broj), cmp.Compare(a.Vrsta, b.Vrsta),
			cmp.Compare(a.Razlog, b.Razlog), cmp.Compare(a.Racunalo, b.Racunalo))
	})
	return out, nil
}

// uzZapis zapisima iz baze doda z, koji nije u bazi, kad je od dana od dalje:
// u redak istog dana, vrste, puta, razloga i računala, ili kao svoj redak
func uzZapis(zapisi []ZapisOdbijenog, z ZapisOdbijenog, od string) []ZapisOdbijenog {
	i := slices.IndexFunc(zapisi, func(x ZapisOdbijenog) bool {
		return x.Dan == z.Dan && x.Vrsta == z.Vrsta && x.Put == z.Put && x.Razlog == z.Razlog && x.Racunalo == z.Racunalo
	})
	switch {
	case i >= 0:
		zapisi[i].Broj += z.Broj
		zapisi[i].Zadnje = z.Zadnje
	case z.Dan >= od:
		zapisi = append(zapisi, z)
	}
	return zapisi
}

// KvaroviRazmjene su upozorenja za pločicu razmjene o kvarovima koji se
// sami ne poprave: poznato računalo u zadnja 24 sata zove ovo, a vrata ga
// ne puste jer ovdje nije član mreže (UpozorenjeZoveNijeClan), i promjene
// s krivim potpisom autora (UpozorenjeKrivPotpis). Rečenice piše
// aplikacija. Greška je greška čitanja zapisa odbijenog.
func (s *Service) KvaroviRazmjene(ctx context.Context) ([]Upozorenje, error) {
	zapisi, err := s.Odbijeno(ctx, 2)
	if err != nil {
		return nil, err
	}
	granica := time.Now().UTC().Add(-kvaroviOdbijenogUnatrag)
	var ids []string
	for _, z := range zapisi {
		if kvarNijeClan(z, granica) && !slices.Contains(ids, z.Racunalo) {
			ids = append(ids, z.Racunalo)
		}
	}
	slices.Sort(ids)
	var out []Upozorenje
	for _, id := range ids {
		out = append(out, Upozorenje{Vrsta: UpozorenjeZoveNijeClan, Racunalo: s.imeRacunala(ctx, id)})
	}
	return append(out, s.kvaroviPotpisa(ctx, zapisi, granica)...), nil
}

// kvaroviPotpisa su upozorenja za pločicu o promjenama s krivim potpisom
// autora nakon granice: jedno po računalu od kojeg su stigle, i jedno za
// uvoz (bez računala)
func (s *Service) kvaroviPotpisa(ctx context.Context, zapisi []ZapisOdbijenog, granica time.Time) []Upozorenje {
	var out []Upozorenje
	vidjeno := map[string]bool{}
	for _, z := range zapisi {
		if z.Vrsta != VrstaVerzija || z.Razlog != RazlogKrivPotpis || z.Zadnje.Before(granica) || vidjeno[z.Racunalo] {
			continue
		}
		vidjeno[z.Racunalo] = true
		u := Upozorenje{Vrsta: UpozorenjeKrivPotpis}
		if z.Racunalo != "" {
			u.Racunalo = s.imeRacunala(ctx, z.Racunalo)
		}
		out = append(out, u)
	}
	return out
}

// kvarNijeClan: vrata nakon granice nisu pustila poznato računalo jer nije član
func kvarNijeClan(z ZapisOdbijenog, granica time.Time) bool {
	return z.Vrsta == VrstaVrata && z.Razlog == string(syncnet.VrataNijeClan) && z.Racunalo != "" && !z.Zadnje.Before(granica)
}

// imeRacunala je ime poznatog računala za pločicu, inače njegova oznaka
func (s *Service) imeRacunala(ctx context.Context, id string) string {
	if p, err := s.GetPeer(ctx, id); err == nil && p != nil {
		return label(*p)
	}
	return id
}
