package sync

// Zapis rupa u bazi (rupe.go): tablica rupe_knjige (internal/db/schema.go)
// i pravilo čuvanja, koje zapisuje aplikacija (PraviloPrihvata.Upisi; u
// goCOP-u rupe_pravilo). Pišu se samo pod bravom upisa, u jednoj
// transakciji, a brojač rupeMijenja raste nakon nje, kad je nekom ključu
// narastao raspon za koji ovo računalo ne jamči.

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"maps"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// Upitnik je ono iz čega se zapis rupa i pravila čita: baza ili transakcija
type Upitnik interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// pocetakRupa uzme zapis rupa prije čitanja verzija, redom: brojač
// rupeMijenja, pravilo, rupe. Granicu knjige razgovor je pročitao prije
// toga. Kad se išta ne da pročitati, ne jamči se ni za što.
func (s *Service) pocetakRupa(ctx context.Context) pocetakRupa {
	pravilo := s.praviloRupa()
	p := pocetakRupa{ja: s.node.ID, broj: s.rupeMijenja.Load(), podOgradom: pravilo.PodOgradom}
	staro, zapisano, errPravila := pravilo.Procitaj(ctx, s.db)
	kljucevi, errRupa := citajRupe(ctx, s.db)
	sada := pravilo.Sada()
	sire := zapisano && sada.ProsirenoOd(staro)
	p.poznato = errPravila == nil && errRupa == nil
	p.virtualno = !zapisano && sada.Ograduje()
	p.zapisati = sire || p.virtualno
	p.kljucevi = sirenjem(kljucevi, sire)
	return p
}

// sirenjem je zapis rupa kad je pravilo prošireno (sire): odbijeno se traži
func sirenjem(kljucevi map[string]rupaKljuca, sire bool) map[string]rupaKljuca {
	if sire {
		for k, rk := range kljucevi {
			kljucevi[k] = rk.sirenjem()
		}
	}
	return kljucevi
}

const citajRupeSQL = `SELECT node_id, channel, odbijeno_od, odbijeno_do, trazi_od, trazi_do FROM rupe_knjige`

// citajRupe pročita zapis rupa, po ključu granice
func citajRupe(ctx context.Context, q Upitnik) (map[string]rupaKljuca, error) {
	rows, err := q.QueryContext(ctx, citajRupeSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]rupaKljuca{}
	for rows.Next() {
		var autor, kanal string
		var rk rupaKljuca
		if err := rows.Scan(&autor, &kanal, &rk.odbijeno.Od, &rk.odbijeno.Do, &rk.trazi.Od, &rk.trazi.Do); err != nil {
			return nil, err
		}
		out[ledger.FrontierKey(autor, kanal)] = rk
	}
	return out, rows.Err()
}

// citajRupu pročita zapis jednog ključa; bez retka je prazan
func citajRupu(ctx context.Context, q Upitnik, k string) (rupaKljuca, error) {
	autor, kanal := ledger.SplitFrontierKey(k)
	var rk rupaKljuca
	err := q.QueryRowContext(ctx, citajRupeSQL+` WHERE node_id = ? AND channel = ?`, autor, kanal).
		Scan(new(string), new(string), &rk.odbijeno.Od, &rk.odbijeno.Do, &rk.trazi.Od, &rk.trazi.Do)
	if errors.Is(err, sql.ErrNoRows) {
		return rupaKljuca{}, nil
	}
	return rk, err
}

// promijeniRupe promijeni zapis rupa pod bravom upisa, u jednoj
// transakciji: uskladi pravilo, pa svaki ključ iz promjene. Kad je ijedan
// raspon za koji ovo računalo ne jamči narastao, nakon transakcije digne
// brojač rupeMijenja. Bez promjene ključa i pravila transakciju ne otvara,
// pa kvar tablice rupa ne zaustavlja dostavu u mreži bez rupa. Prije
// transakcije pročita pravilo i ogradu (podOgradom) i to ostavi u p, pa
// smanjenje nakon upisa traži isto odbijeno kao i zapis prije njega.
func (s *Service) promijeniRupe(ctx context.Context, p *promjenaRupa, korak korakRupa) error {
	if !p.pravilo && !p.ima() {
		return nil
	}
	*p = s.podOgradom(*p)
	var naraslo bool
	err := s.uTransakciji(ctx, func(tx *sql.Tx) (err error) {
		naraslo, err = s.rupeUTransakciji(ctx, tx, *p, korak)
		return err
	})
	s.javiRast(naraslo, err)
	return err
}

// podOgradom pročita, pod bravom upisa, pravilo čuvanja (sada) pa stanje
// ograde. Narastaj ograde mijenja se sa svakom promjenom pravila, pa kad je
// isti kao prije odluka accepta, pravilo pročitano prije njega je ono po
// kojem je accept odbijao i smije se uz odbijeno zapisati. Inače je ograda
// od tada popustila i odbijeno se traži (uzOgradu); pravilo se može
// proširiti i dok razgovor ili uvoz čeka bravu, a šire pravilo može prije
// zapisati i drugi razgovor, pa usporedba sa spremljenim nije dovoljna.
func (s *Service) podOgradom(p promjenaRupa) promjenaRupa {
	p.sada = s.praviloRupa().Sada()
	return p.uzOgradu(s.ogradaSada())
}

// rupeUTransakciji uskladi pravilo i promijeni ključeve; javlja je li koji
// raspon narastao
func (s *Service) rupeUTransakciji(ctx context.Context, tx *sql.Tx, p promjenaRupa, korak korakRupa) (bool, error) {
	prvi, err := s.uskladiPravilo(ctx, tx, p.sada)
	if err != nil {
		return false, err
	}
	naraslo, err := s.upisiKljuceve(ctx, tx, p, korak)
	return prvi || naraslo, err
}

// javiRast digne brojač rupeMijenja kad je zapis upisan, a raspon narastao
func (s *Service) javiRast(naraslo bool, err error) {
	if naraslo && err == nil {
		s.rupeMijenja.Add(1)
	}
}

// uskladiPravilo pročita spremljeno pravilo čuvanja i usporedi ga sa
// sadašnjim (sada, podOgradom). Bez spremljenoga napravi jednokratni korak
// (prviKorak), a uz prošireno pravilo odbijeno prebaci u trazi
// (prosiriOdbijeno). Zatim zapiše sadašnje pravilo. Javlja je li prvi
// korak dodao rupe.
func (s *Service) uskladiPravilo(ctx context.Context, tx *sql.Tx, sada StanjePravila) (bool, error) {
	pravilo := s.praviloRupa()
	staro, zapisano, err := pravilo.Procitaj(ctx, tx)
	if err != nil {
		return false, err
	}
	prvi, err := s.prviKorak(ctx, tx, !zapisano && sada.Ograduje(), pravilo.PodOgradom)
	if err != nil {
		return false, err
	}
	sire := zapisano && sada.ProsirenoOd(staro)
	if err := s.prosiriOdbijeno(ctx, tx, sire); err != nil {
		return false, err
	}
	return prvi, pravilo.Upisi(ctx, tx, sada.ZaZapis(staro, sire), s.sadRupa())
}

// grupeKnjigeSQL: najveća verzija svakog tuđeg ključa (autor, kanal)
const grupeKnjigeSQL = `SELECT node_id, channel, MAX(version_id) FROM record_versions
	WHERE node_id <> ? GROUP BY node_id, channel`

// prviKorakSQL: za tuđi ključ ovo računalo ne jamči ni za što do najveće
// verzije koju drži
const prviKorakSQL = `INSERT INTO rupe_knjige (node_id, channel, odbijeno_od, odbijeno_do)
	VALUES (?, ?, '', ?)
	ON CONFLICT(node_id, channel) DO UPDATE SET odbijeno_od = '', odbijeno_do = max(rupe_knjige.odbijeno_do, excluded.odbijeno_do)`

// prviKorak je jednokratni korak: računalo koje
// prvi put pokreće ovaj program s uključenom ogradom (treba: pravilo još
// nije zapisano, a ograda nešto odbija) zapiše da za tuđe verzije u
// kanalima pod ogradom (podOgradom) ispod svoje granice ne jamči, jer prije
// nije bilježilo što je odbilo. Ključevi se najprije skupe, jer se upisuje
// u istoj transakciji.
func (s *Service) prviKorak(ctx context.Context, tx *sql.Tx, treba bool, podOgradom func(kanal string) bool) (bool, error) {
	if !treba {
		return false, nil
	}
	kljucevi, err := tudjiKljuceviPodOgradom(ctx, tx, s.node.ID, podOgradom)
	if err != nil {
		return false, err
	}
	for _, k := range kljucevi {
		if _, err := tx.ExecContext(ctx, prviKorakSQL, k.cvor, k.kanal, k.najveca); err != nil {
			return false, err
		}
	}
	return true, nil
}

// kljucKnjige je tuđi ključ (autor, kanal) s najvećom verzijom u knjizi
type kljucKnjige struct{ cvor, kanal, najveca string }

// tudjiKljuceviPodOgradom su tuđi ključevi kanala pod ogradom
func tudjiKljuceviPodOgradom(ctx context.Context, tx *sql.Tx, ja string, podOgradom func(kanal string) bool) ([]kljucKnjige, error) {
	rows, err := tx.QueryContext(ctx, grupeKnjigeSQL, ja)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []kljucKnjige
	for rows.Next() {
		var k kljucKnjige
		if err := rows.Scan(&k.cvor, &k.kanal, &k.najveca); err != nil {
			return nil, err
		}
		if podOgradom(k.kanal) {
			out = append(out, k)
		}
	}
	return out, rows.Err()
}

// prosiriOdbijenoSQL: odbijeno po užem pravilu prelazi u trazi
const prosiriOdbijenoSQL = `UPDATE rupe_knjige SET
	trazi_od = CASE WHEN trazi_do = '' THEN odbijeno_od ELSE min(trazi_od, odbijeno_od) END,
	trazi_do = max(trazi_do, odbijeno_do),
	trazi_nastalo = coalesce(trazi_nastalo, ?),
	odbijeno_od = '', odbijeno_do = ''
	WHERE odbijeno_do <> ''`

// prosiriOdbijeno: uz prošireno pravilo (sire) ono što je ovo računalo
// odbilo možda sad prima, pa ga traži
func (s *Service) prosiriOdbijeno(ctx context.Context, tx *sql.Tx, sire bool) error {
	if !sire {
		return nil
	}
	_, err := tx.ExecContext(ctx, prosiriOdbijenoSQL, s.sadRupa())
	return err
}

// sadRupa je vrijeme upisa u zapis rupa, na sekundu, po satu granice
// odbijenih (sadOdbijenih), pa ga test smije pomaknuti
func (s *Service) sadRupa() time.Time { return s.sadOdbijenih().UTC().Truncate(time.Second) }

// upisiKljuceve promijeni zapis svakog ključa iz promjene, redom ključa;
// javlja je li ijednom narastao raspon za koji ovo računalo ne jamči
func (s *Service) upisiKljuceve(ctx context.Context, tx *sql.Tx, p promjenaRupa, korak korakRupa) (bool, error) {
	naraslo := false
	for _, k := range slices.Sorted(maps.Keys(p.kljucevi)) {
		staro, err := citajRupu(ctx, tx, k)
		if err != nil {
			return false, err
		}
		novo := korak(p.kljucevi[k], staro)
		naraslo = naraslo || veci(novo, staro)
		if err := s.upisiRupu(ctx, tx, k, staro, novo); err != nil {
			return false, err
		}
	}
	return naraslo, nil
}

const upisiRupuSQL = `INSERT INTO rupe_knjige (node_id, channel, odbijeno_od, odbijeno_do, trazi_od, trazi_do, trazi_nastalo)
	VALUES (?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(node_id, channel) DO UPDATE SET odbijeno_od = excluded.odbijeno_od, odbijeno_do = excluded.odbijeno_do,
		trazi_od = excluded.trazi_od, trazi_do = excluded.trazi_do,
		trazi_nastalo = CASE WHEN excluded.trazi_do = '' THEN NULL ELSE coalesce(rupe_knjige.trazi_nastalo, excluded.trazi_nastalo) END`

// upisiRupu upiše novi zapis ključa kad se razlikuje od starog; prazan
// zapis briše redak
func (s *Service) upisiRupu(ctx context.Context, tx *sql.Tx, k string, staro, novo rupaKljuca) error {
	if novo == staro {
		return nil
	}
	javiNedostaje(k, staro, novo)
	autor, kanal := ledger.SplitFrontierKey(k)
	if novo.prazna() {
		_, err := tx.ExecContext(ctx, `DELETE FROM rupe_knjige WHERE node_id = ? AND channel = ?`, autor, kanal)
		return err
	}
	_, err := tx.ExecContext(ctx, upisiRupuSQL, autor, kanal, novo.odbijeno.Od, novo.odbijeno.Do, novo.trazi.Od, novo.trazi.Do, nastaloTrazi(novo.trazi, s.sadRupa()))
	return err
}

// nastaloTrazi je trazi_nastalo novog retka: vrijeme kad ključ traži, a
// bez trazi ništa. Postojeći redak zadrži svoje (upisiRupuSQL).
func nastaloTrazi(trazi raspon, sad time.Time) any {
	if trazi.prazan() {
		return nil
	}
	return sad
}

// javiNedostaje zapiše u dnevnik kad ključ počne tražiti
func javiNedostaje(k string, staro, novo rupaKljuca) {
	if staro.trazi.prazan() && !novo.trazi.prazan() {
		autor, kanal := ledger.SplitFrontierKey(k)
		log.Printf("razmjena: od računala %s u %s možda nedostaju zapisi (drugo računalo ih nije čuvalo ili još čekaju provjeru potpisa); traže se od ostalih računala", autor, opisKanala(kanal))
	}
}

// opisKanala je kanal za dnevnik: zajednički kanal nema imena
func opisKanala(kanal string) string {
	if kanal == "" {
		return "zajedničkim podacima"
	}
	return "kanalu " + kanal
}

// PripremiRupe zapiše pravilo čuvanja pod bravom upisa i, kad ga još nema
// a ograda je uključena, napravi jednokratni korak (prviKorak). Zove se
// pri pokretanju, nakon PostaviPraviloPrihvata; greška ide samo u
// dnevnik, a razgovor i uvoz pokušaju opet. Uz to zapiše i rupe za verzije
// s nečitljivim vremenom koje su već u knjizi (pripremiNecitljive).
func (s *Service) PripremiRupe(ctx context.Context) {
	if err := s.pripremiNecitljive(ctx); err != nil {
		log.Printf("razmjena: verzije s nečitljivim vremenom nastanka nisu pregledane: %v", err)
	}
	if err := s.rupePodBravom(ctx, promjenaRupa{pravilo: true}, promjenaKljuca.prosiri); err != nil {
		log.Printf("razmjena: pravilo čuvanja za rupe u nizu nije zapisano: %v", err)
	}
}

// obrisiRupeKanala uz brisanje kanala (obrisi) briše i rupe tuđih ključeva
// tog kanala: njihove verzije odlaze cijele, pa ponovno praćenje dohvati
// sve iznova. Ide u istoj transakciji kao brisanje verzija.
func obrisiRupeKanala(ctx context.Context, tx *sql.Tx, kanal, ja string, obrisi bool) error {
	if !obrisi {
		return nil
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM rupe_knjige WHERE channel = ? AND node_id <> ?`, kanal, ja)
	return err
}

// najduljeTrazi je koliko ključ smije tražiti prije nego što ode na pločicu
const najduljeTrazi = 24 * time.Hour

const nedostajeDuljeSQL = `SELECT r.node_id, coalesce(nullif(p.name, ''), r.node_id), r.channel FROM rupe_knjige r
	LEFT JOIN peers p ON p.node_id = r.node_id
	WHERE r.trazi_do <> '' AND r.trazi_nastalo <= ? ORDER BY 2, 1`

// NedostajeDulje su upozorenja za pločicu razmjene (UpozorenjeNedostaju,
// s imenom autora; rečenicu piše aplikacija): po autoru, ima li
// ključ (područje i godina) koji traži dulje od najduljeTrazi. Ključ u
// kanalu koji ovaj čvor ne prati ne broji se: trazi ga tamo samo čuva od
// jamstva drugima (npr. nakon uvoza arhive), a ne traži se (trazim), pa ne
// bi nestao nikad. Kad se pretplate ne daju pročitati, broje se svi. Kad se
// zapis ne da pročitati, upozorenja nema. Verzija koja čeka zauvijek
// (nepotpisana verzija prava napisana prije potpisivanja, zaCekanje) drži
// traženje svog ključa trajno, pa je i upozorenje za njezina autora
// trajno; po zapisu rupa ne razlikuje se od verzije koja nedostaje.
func (s *Service) NedostajeDulje(ctx context.Context) []Upozorenje {
	var prati func(string) bool
	if w, err := s.CurrentWants(ctx); err == nil {
		prati = s.wantsFunc(ctx, &w)
	}
	rows, err := s.db.QueryContext(ctx, nedostajeDuljeSQL, s.sadRupa().Add(-najduljeTrazi))
	if err != nil {
		return nil
	}
	defer rows.Close()
	return upozorenjaNedostaje(rows, prati)
}

// upozorenjaNedostaje su upozorenja iz redaka nedostajeDuljeSQL (autor,
// ime, kanal): jedno po autoru, a redak u kanalu koji ovaj čvor ne prati
// (prati) ne broji se; bez prati broje se svi. Redak koji se ne da
// pročitati preskoči se.
func upozorenjaNedostaje(rows *sql.Rows, prati func(string) bool) []Upozorenje {
	var out []Upozorenje
	javljen := map[string]bool{}
	for rows.Next() {
		var autor, ime, kanal string
		if rows.Scan(&autor, &ime, &kanal) != nil || javljen[autor] || (prati != nil && !prati(kanal)) {
			continue
		}
		javljen[autor] = true
		out = append(out, Upozorenje{Vrsta: UpozorenjeNedostaju, Racunalo: ime})
	}
	return out
}
