package sync

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Stanje sinkronizacije po čvoru. Za razliku od zapisa čvora (koji putuje),
// ovo je odnos OVOG čvora s tim čvorom i ostaje lokalno: kad je zadnji put
// pokušano, kad je uspjelo, koliko je trajalo, dokle drugi zna (njegova
// granica, frontier) i koliko puta zaredom nije odgovorio. Iz toga
// nadzorna ploča zna tko je na mreži, tko zaostaje i gdje zapinje.

// SyncState je zadnje poznato stanje razmjene s jednim čvorom
type SyncState struct {
	LastAttempt *time.Time        `json:"last_attempt,omitempty"`
	LastOK      *time.Time        `json:"last_ok,omitempty"`
	LastError   string            `json:"last_error,omitempty"`
	Applied     int               `json:"applied"`     // primljeno u zadnjoj uspješnoj razmjeni
	Sent        int               `json:"sent"`        // poslano u zadnjoj uspješnoj razmjeni
	DurationMs  int               `json:"duration_ms"` // trajanje zadnje razmjene
	Fails       int               `json:"fails"`       // neuspjeli pokušaji zaredom
	Frontier    map[string]string `json:"-"`           // dokle drugi čvor zna, po autoru
	// Program i Gradnja su izdanje i puna oznaka programa koje je drugi
	// čvor zadnji put javio; prazno = stariji program koji ih ne javlja
	Program string `json:"program,omitempty"`
	Gradnja string `json:"gradnja,omitempty"`
	// ProgramPoznat: stanje je upisao program koji bilježi inačicu, pa
	// prazan Program znači da je drugi čvor ne javlja. Redak upisan prije
	// toga (stariji program na ovom čvoru) o inačici ne govori ništa.
	ProgramPoznat bool `json:"-"`
	// Tailscale su adrese koje je drugi čvor javio u izravnom razgovoru;
	// ostaju na ovom računalu (vidi tailscale.go)
	Tailscale []string `json:"tailscale,omitempty"`
	// Naucene su adrese drugog čvora koje je ovo računalo naučilo, od
	// najnovijeg uspjeha; i one ostaju na ovom računalu (naucene_adrese.go)
	Naucene []string `json:"naucene,omitempty"`
	// Mogucnosti, Vrste i CekaNadogradnju su ono što je drugi čvor javio da
	// zna (razmjena/mogucnosti.go), očišćeno (Znanje.OciscenoUz). Prazne
	// Mogucnosti uz MogucnostiPoznate znače da nije javio nijednu ispravnu
	// oznaku (stariji program ih ne javlja), pa vrijedi razmjena/1, isto kao
	// po živoj granici; bez MogucnostiPoznate redak je upisan prije toga i
	// ne govori ništa. Vrste su imena tablica, pa ne idu na ploču.
	Mogucnosti        []string       `json:"mogucnosti,omitempty"`
	Vrste             map[string]int `json:"-"`
	CekaNadogradnju   int            `json:"ceka_nadogradnju,omitempty"` // broj zapisa, ne verzija
	MogucnostiPoznate bool           `json:"-"`
	// Uloge su poslovi koje drugi čvor javlja da radi za mrežu, od onih
	// koje ovaj program zna (PrijaviUloge), samo za prikaz na Stanju
	// razmjene; prazno: nema nijednu ili ih stariji program ne javlja
	Uloge []string `json:"uloge,omitempty"`
	// Dodatno su polja znanja aplikacije koja je drugi čvor javio
	// (PrijaviPoljeZnanja), samo ona čiji istoimeni stupac peer_sync ima,
	// redom prijave. Stranica ih dobije pod istim ključem, iza svih ostalih
	// (MarshalJSON).
	Dodatno []syncnet.PoljeZnanja `json:"-"`
	// Put je put zadnje razmjene i brojači od tada (put_razmjene.go)
	Put PutRazmjene `json:"put"`
}

// syncOutcome je ishod jedne razmjene za bilješku
type syncOutcome struct {
	applied, sent    int
	frontier         map[string]string
	program, gradnja string         // što je drugi čvor javio o svom programu
	tailscale        []string       // Tailscale adrese koje je drugi čvor javio
	znanje           syncnet.Znanje // što je drugi čvor javio da zna
	// dodatno su polja znanja aplikacije kako ih je drugi čvor javio,
	// neočišćena; čisti ih zapamtiZnanje
	dodatno []syncnet.PoljeZnanja
	sat     razlikaSata // koliko se satovi dvaju računala razlikuju
	naseDo  time.Time   // dokle drugi čvor ima zapise ovog računala
	took    time.Duration
	err     error
	// dolazna: razmjenu je započeo drugi čvor, pa je njegova adresa veze
	// samo tvrdnja s prolaznim portom (nauci)
	dolazna bool
	// ucenje je adresa koju veza smije naučiti ili predložiti (izVeze);
	// prazno kad ne smije
	ucenje string
	// put veze, je li adresa druge strane privatna, RTT i bajtovi (uzVezu)
	// i razlog zašto razmjena nije išla boljim putem (SyncWith)
	put                syncnet.Put
	privatna           bool
	rtt                time.Duration
	primljeno, poslano int64
	razlog             syncnet.RazlogPuta
}

// ishodRazmjene slaže bilješku iz onoga što je exchange vratio; inačica
// programa vrijedi i kad je razgovor pukao nakon što je granica stigla. Od
// onoga što je druga strana javila ostaje samo ograđeno: izdanje i gradnja
// skraćeni, očišćeno znanje (uz uloge koje aplikacija zna) i granica koja
// nije prevelika.
func ishodRazmjene(applied, sent int, theirs frontierMsg, prednost, uloge []string, took time.Duration, err error) syncOutcome {
	return syncOutcome{applied: applied, sent: sent, frontier: granicaZaPamcenje(theirs.Frontier),
		program: skrati(theirs.Program, najduljiProgram), gradnja: skrati(theirs.Gradnja, najduljiProgram),
		tailscale: theirs.tailscale, znanje: theirs.Znanje.OciscenoUz(prednost, uloge), dodatno: theirs.Dodatno, sat: theirs.razlikaSata, naseDo: theirs.naseDo, took: took, err: err}
}

// recordSyncState upisuje ishod razmjene u lokalno stanje
func (s *Service) recordSyncState(ctx context.Context, nodeID string, o syncOutcome) {
	now := time.Now().UTC()
	frontier := "{}"
	if o.frontier != nil {
		if b, err := json.Marshal(o.frontier); err == nil {
			frontier = string(b)
		}
	}
	var err error
	if o.err == nil {
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO peer_sync (node_id, their_frontier, last_attempt, last_ok, last_error, applied, sent, duration_ms, fails, program, gradnja, program_poznat)
			VALUES (?, ?, ?, ?, '', ?, ?, ?, 0, ?, ?, 1)
			ON CONFLICT(node_id) DO UPDATE SET their_frontier = excluded.their_frontier, last_attempt = excluded.last_attempt,
				last_ok = excluded.last_ok, last_error = '', applied = excluded.applied, sent = excluded.sent,
				duration_ms = excluded.duration_ms, fails = 0, program = excluded.program, gradnja = excluded.gradnja,
				program_poznat = 1`,
			nodeID, frontier, now, now, o.applied, o.sent, o.took.Milliseconds(), o.program, o.gradnja)
	} else {
		// Razgovor koji je pukao prije granice ne zna ništa o programu
		// drugog čvora: poznata inačica ostaje, ne briše se praznim.
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO peer_sync (node_id, their_frontier, last_attempt, last_ok, last_error, applied, sent, duration_ms, fails, program, gradnja, program_poznat)
			VALUES (?, '{}', ?, NULL, ?, 0, 0, ?, 1, ?, ?, ?)
			ON CONFLICT(node_id) DO UPDATE SET last_attempt = excluded.last_attempt, last_error = excluded.last_error,
				duration_ms = excluded.duration_ms, fails = peer_sync.fails + 1,
				program = CASE WHEN excluded.program <> '' THEN excluded.program ELSE peer_sync.program END,
				gradnja = CASE WHEN excluded.program <> '' THEN excluded.gradnja ELSE peer_sync.gradnja END,
				program_poznat = CASE WHEN excluded.program <> '' THEN 1 ELSE peer_sync.program_poznat END`,
			nodeID, now, o.err.Error(), o.took.Milliseconds(), o.program, o.gradnja, boolInt(o.program != ""))
	}
	if err != nil {
		fmt.Printf("sinkronizacija: stanje za %s nije spremljeno: %v\n", nodeID, err)
	}
	s.upisiPut(ctx, nodeID, o, now)
}

// zapamtiZnanje pamti što je drugi čvor javio da zna, samo na ovom
// računalu: zapis čvora pišu i druga računala, pa tamo ne ide. Pamti se kad
// je granica stigla, pa uspjeh s čvorom 0.0.38, koji ne javlja ništa,
// ostavi prazno, a za njega tada vrijedi razmjena/1.
func (s *Service) zapamtiZnanje(ctx context.Context, nodeID string, o syncOutcome) {
	if !granicaStigla(o) {
		return
	}
	z := o.znanje.OciscenoUz(s.prednost(), s.poznateUloge())
	stupci, vrijednosti := s.stupciPolja(s.ocisceniDodatni(o.dodatno))
	upis := `INSERT INTO peer_sync (node_id, mogucnosti, vrste, ceka_nadogradnju, mogucnosti_poznate, uloge` + stupci.popis + `) VALUES (?, ?, ?, ?, 1, ?` + stupci.mjesta + `)
		ON CONFLICT(node_id) DO UPDATE SET mogucnosti = excluded.mogucnosti, vrste = excluded.vrste,
			ceka_nadogradnju = excluded.ceka_nadogradnju, mogucnosti_poznate = 1, uloge = excluded.uloge` + stupci.izmjena
	argumenti := append([]any{nodeID, uStupac(z.Mogucnosti), uStupac(z.Vrste), z.CekaNadogradnju, uStupac(z.Uloge)}, vrijednosti...)
	if _, err := s.db.ExecContext(ctx, upis, argumenti...); err != nil {
		log.Printf("razmjena: što zna čvor %s nije spremljeno: %v", nodeID, err)
	}
}

// granicaStigla javlja je li granica druge strane stigla: razgovor je
// uspio, ili je pukao nakon što je druga strana javila program. Isti uvjet
// čuva inačicu programa u recordSyncState.
func granicaStigla(o syncOutcome) bool {
	return o.err == nil || o.program != ""
}

// uStupac je JSON za stupac peer_sync. Prazno (nil, prazan popis ili
// mapa) ostaje prazan tekst: prazan stupac znači da druga strana nije
// javila ništa.
func uStupac(v any) string {
	b, _ := json.Marshal(v) // popis teksta i mapa teksta na broj uvijek se daju zapisati
	if s := string(b); !slices.Contains([]string{"null", "[]", "{}"}, s) {
		return s
	}
	return ""
}

// syncStates čita stanje razmjene za sve čvorove
func (s *Service) syncStates(ctx context.Context) (map[string]SyncState, error) {
	polja, imena := s.stupciZaCitanje()
	rows, err := s.db.QueryContext(ctx, `SELECT node_id, their_frontier, last_attempt, last_ok, last_error, applied, sent, duration_ms, fails, program, gradnja, program_poznat, tailscale,
		mogucnosti, vrste, ceka_nadogradnju, mogucnosti_poznate, adrese, uloge,
		put, put_privatna, rtt_ms, put_od, put_razlog, put_pokusaji, put_uspjesi, put_neuspjesi, put_primljeno, put_poslano, zadnji_zvao,
		priprema_pokusaji, priprema_uspjesi, priprema_neuspjesi`+polja+` FROM peer_sync`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SyncState{}
	pauze := s.pripreme.pauzeDo(time.Now()) // dok je par u pauzi, pločica kaže kad WEB sync pokušava ponovno
	for rows.Next() {
		var id, frontier, ts, mogucnosti, vrste, adrese, uloge string
		dodatno := make([]string, len(imena))
		var st SyncState
		var attempt, ok, od sql.NullTime
		p := &st.Put
		cilj := []any{&id, &frontier, &attempt, &ok, &st.LastError, &st.Applied, &st.Sent, &st.DurationMs, &st.Fails, &st.Program, &st.Gradnja, &st.ProgramPoznat, &ts,
			&mogucnosti, &vrste, &st.CekaNadogradnju, &st.MogucnostiPoznate, &adrese, &uloge,
			&p.Put, &p.Privatna, &p.RTTMs, &od, &p.Razlog, &p.Pokusaji, &p.Uspjesi, &p.Neuspjesi, &p.Primljeno, &p.Poslano, &p.ZadnjiZvao,
			&p.PripremaPokusaji, &p.PripremaUspjesi, &p.PripremaNeuspjesi}
		for i := range dodatno {
			cilj = append(cilj, &dodatno[i])
		}
		if err := rows.Scan(cilj...); err != nil {
			return nil, err
		}
		st.LastAttempt, st.LastOK, p.Od = vrijemeIz(attempt), vrijemeIz(ok), vrijemeIz(od)
		p.Naziv, p.PonovnoU = syncnet.NazivPuta(p.Put, p.Privatna), pauze[id]
		_ = json.Unmarshal([]byte(frontier), &st.Frontier)
		_ = json.Unmarshal([]byte(ts), &st.Tailscale)
		_ = json.Unmarshal([]byte(mogucnosti), &st.Mogucnosti) // prazno: druga strana nije javila ništa
		_ = json.Unmarshal([]byte(vrste), &st.Vrste)
		_ = json.Unmarshal([]byte(uloge), &st.Uloge) // prazno: nema uloga ili ih ne javlja
		for i, v := range dodatno {
			if v != "" { // prazno: druga strana polje ne javlja
				st.Dodatno = append(st.Dodatno, syncnet.PoljeZnanja{Ime: imena[i], Vrijednost: json.RawMessage(v)})
			}
		}
		st.Naucene = adreseNaucenih(naucenaIz(adrese))
		out[id] = st
	}
	return out, rows.Err()
}

// ---------- raspored ----------

// SetInterval pamti razmak automatske sinkronizacije; iz njega slijedi što
// je "svježe", a što "šuti"
func (s *Service) SetInterval(every time.Duration) {
	s.mu.Lock()
	s.every = every
	s.mu.Unlock()
}

func (s *Service) interval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.every <= 0 {
		return 5 * time.Minute
	}
	return s.every
}

// due javlja je li red na taj čvor: stalno izloženi i oni koji odgovaraju
// zovu se svaki put, a tko redom šuti zove se sve rjeđe (do 8 razmaka),
// da desetak ugašenih laptopa ne troši svaki krug
func due(p Peer, st SyncState, every time.Duration, now time.Time) bool {
	if p.IsBootstrap || st.Fails == 0 || st.LastAttempt == nil {
		return true
	}
	backoff := st.Fails
	if backoff > 8 {
		backoff = 8
	}
	return now.Sub(*st.LastAttempt) >= time.Duration(backoff)*every
}

// najviseOdlaznih je broj razgovora koje automatski krugovi zajedno, ili jedna
// ručna razmjena sa svima, vode odjednom
const najviseOdlaznih = 4

// syncPeers razmjenjuje s popisom čvorova istodobno, po četiri odjednom:
// što je više dostupnih računala, to brže svi dobiju sve
func (s *Service) syncPeers(ctx context.Context, list []Peer) map[string]IshodRazmjene {
	for _, p := range list {
		s.uRazmjeni.dodaj(p.NodeID)
	}
	return s.razmijeniSa(ctx, list, make(chan struct{}, najviseOdlaznih))
}

// razmijeniSa razmjenjuje s čvorovima koje je pozivatelj označio u uRazmjeni,
// svaki razgovor na jednom od mjesta, i svakom na kraju skine oznaku
func (s *Service) razmijeniSa(ctx context.Context, list []Peer, mjesta chan struct{}) map[string]IshodRazmjene {
	out := map[string]IshodRazmjene{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range list {
		wg.Go(func() {
			defer s.uRazmjeni.pusti(p.NodeID)
			applied, sent, krugova, err := s.razgovoriZaRedom(ctx, p.NodeID, mjesta)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out[p.NodeID] = IshodRazmjene{Greska: err}
				return
			}
			out[p.NodeID] = IshodRazmjene{Primljeno: applied, Poslano: sent, Krugova: krugova}
		})
	}
	wg.Wait()
	return out
}

// SyncDue je krug automatske sinkronizacije: svi kojima je red, osim onih s
// kojima razmjena još traje
func (s *Service) SyncDue(ctx context.Context) map[string]IshodRazmjene {
	list, err := s.ListPeers(ctx)
	if err != nil {
		return map[string]IshodRazmjene{KljucSvih: {Greska: err}}
	}
	states, _ := s.syncStates(ctx)
	now := time.Now().UTC()
	var pick []Peer
	for _, p := range list {
		if due(p, states[p.NodeID], s.interval(), now) && s.uRazmjeni.zauzmi(p.NodeID) {
			pick = append(pick, p)
		}
	}
	return s.razmijeniSa(ctx, pick, s.mjestaKruga)
}

// zauzeti broji, po čvoru, razmjene koje traju ili čekaju red
type zauzeti struct {
	mu   sync.Mutex
	broj map[string]int
}

func (z *zauzeti) dodaj(nodeID string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.uvecaj(nodeID)
}

// uvecaj traži zaključan mu
func (z *zauzeti) uvecaj(nodeID string) {
	if z.broj == nil {
		z.broj = map[string]int{}
	}
	z.broj[nodeID]++
}

// zauzmi doda razmjenu samo kad s čvorom nijedna ne traje
func (z *zauzeti) zauzmi(nodeID string) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.broj[nodeID] > 0 {
		return false
	}
	z.uvecaj(nodeID)
	return true
}

func (z *zauzeti) pusti(nodeID string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.broj[nodeID]--; z.broj[nodeID] <= 0 {
		delete(z.broj, nodeID)
	}
}

// ---------- nadzorna ploča ----------

// wantsOf ograđuje zaostatak na kanale koje drugi čvor uopće drži: što
// nema u granici, nije ni pretplaćen, pa mu ne nedostaje
func (ps PeerStatus) wantsOf() func(string) bool {
	held := map[string]bool{}
	for key := range ps.State.Frontier {
		_, ch := ledger.SplitFrontierKey(key)
		held[ch] = true
	}
	return func(channel string) bool { return channel == "" || held[channel] }
}

// PeerStatus je jedan čvor na nadzornoj ploči
type PeerStatus struct {
	Peer
	State         SyncState `json:"state"`
	Member        bool      `json:"member"`
	MemberProblem string    `json:"member_problem,omitempty"`
	// Clanstvo je zašto članstvo ne vrijedi; MemberProblem iz njega piše
	// aplikacija
	Clanstvo Nevazenje `json:"-"`
	// ClanstvoNepoznato: popis članstava, ili baš članstvo ovog računala,
	// nije se dalo pročitati, pa se ne zna ima li važeće članstvo
	ClanstvoNepoznato bool `json:"clanstvo_nepoznato,omitempty"`
	// RokClanstva je rok članstva tog računala, kad ga ovaj čvor zna
	RokClanstva  *Rok   `json:"rok_clanstva,omitempty"`
	Backlog      int    `json:"backlog"`      // naših verzija koje taj čvor još nema (po zadnjoj granici)
	Reachability string `json:"reachability"` // online, offline, never
	// SamoDolazi: razmjena s njim uspijeva kad on nazove (npr. laptop izvan
	// kuće kroz tunel), a ovaj čvor njega ne može nazvati
	SamoDolazi bool `json:"samo_dolazi,omitempty"`
	// Program je izdanje na kojem taj čvor radi (prazno: stariji program koji
	// ga ne javlja); RazlicitProgram kaže da nije isto kao ovdje
	Program         string `json:"program,omitempty"`
	Gradnja         string `json:"gradnja,omitempty"`
	RazlicitProgram bool   `json:"razlicit_program,omitempty"`
	// SamoClanstvo: računalo je član mreže, a zapisa među poznatima nema
	// (clanoviBezZapisa), pa ga ovaj čvor ne može nazvati
	SamoClanstvo bool `json:"samo_clanstvo,omitempty"`
	// tailscaleOvdje: ovaj čvor sad ima Tailscale, pa zapamćene Tailscale
	// adrese drugog vrijede
	tailscaleOvdje bool
}

// bezAdrese javlja da ovaj čvor nema nijednu adresu na kojoj bi zvao drugog: ni
// u zapisu čvora ni među naučenima ni Tailscaleovima (te ne idu u zapis). Člana
// bez zapisa ne zove ni na Tailscaleovu.
func (p PeerStatus) bezAdrese() bool {
	if !p.SamoClanstvo && p.tailscaleOvdje && len(p.State.Tailscale) > 0 {
		return false
	}
	return len(p.Addresses)+len(p.State.Naucene) == 0
}

// nijeClan javlja da je pročitano i poznato da računalo nije član mreže
func (p PeerStatus) nijeClan() bool {
	return !p.Member && !p.ClanstvoNepoznato
}

// nedostizan: ovaj čvor drugog ne može nazvati, a podaci među njima nemaju
// drugog puta. Kad je na mreži stalno izložen čvor (posrednik), članovi se
// razmjenjuju preko njega, pa adresa ne treba.
func (p PeerStatus) nedostizan(posrednik bool) bool {
	return p.bezAdrese() && p.Reachability != "online" && !(posrednik && !p.nijeClan())
}

// rokJavljanja je koliko dugo stalno izložen čvor čeka računalo koje sam ne
// može nazvati (npr. laptop ugašen preko praznika), prije nego što upozori
const rokJavljanja = 7 * 24 * time.Hour

// javljaSe: računalo se u roku javljanja razmijenilo s ovim čvorom
func (p PeerStatus) javljaSe(now time.Time) bool {
	return p.State.LastOK != nil && now.Sub(*p.State.LastOK) <= rokJavljanja
}

// razlicitProgram javlja radi li drugi čvor na drugom izdanju: javio je
// drukčije, ili se uspješno razmijenio a ne javlja ga (stariji program).
// Redak iz vremena prije bilježenja inačice ne govori ništa.
func razlicitProgram(nas string, st SyncState) bool {
	if nas == "" {
		return false
	}
	if st.Program != "" {
		return st.Program != nas
	}
	return st.ProgramPoznat && st.LastOK != nil
}

// Status je stanje sinkronizacije ovog čvora za nadzornu ploču
type Status struct {
	NodeID      string       `json:"node_id"`
	NodeName    string       `json:"node_name"`
	Program     string       `json:"program,omitempty"` // izdanje ovog čvora
	Gradnja     string       `json:"gradnja,omitempty"`
	Network     *Network     `json:"network,omitempty"`
	Versions    int          `json:"versions"`
	IntervalSec int          `json:"interval_sec"`
	AutoSync    bool         `json:"auto_sync"`
	Peers       []PeerStatus `json:"peers"`
	Online      int          `json:"online"`
	Total       int          `json:"total"`
	LastOK      *time.Time   `json:"last_ok,omitempty"`
	// Upozorenja su upozorenja ploče kao podatak; Alerts su iste stvari
	// rečenicama, koje upisuje aplikacija
	Upozorenja    []Upozorenje `json:"-"`
	Alerts        []string     `json:"alerts"`
	GeneratedAt   time.Time    `json:"generated_at"`
	LanDiscovered []Discovered `json:"lan,omitempty"`
}

// Status slaže nadzornu ploču: tko je na mreži, koliko ih odgovara, tko
// zaostaje i što ne štima. Uz lan=true kratko pita i lokalnu mrežu.
func (s *Service) Status(ctx context.Context, lan bool) (*Status, error) {
	now := time.Now().UTC()
	every := s.interval()
	st := &Status{NodeID: s.node.ID, NodeName: s.node.Name, Network: s.NetworkInfo(),
		IntervalSec: int(every.Seconds()), AutoSync: s.autoSync(), GeneratedAt: now}
	st.Program, st.Gradnja = s.Program()

	if counts, err := s.rec.Count(ctx); err == nil {
		for _, n := range counts {
			st.Versions += n
		}
	}
	list, err := s.ListPeers(ctx)
	if err != nil {
		return nil, err
	}
	states, err := s.syncStates(ctx)
	if err != nil {
		return nil, err
	}
	members, clanovi, errClanovi := s.procitajClanoveZaPlocu(ctx)

	tailscaleOvdje := len(s.mojeTailscale()) > 0
	poznatih := len(list)
	list = append(list, s.clanoviBezZapisa(ctx, list, clanovi)...)
	for i, p := range list {
		ps := PeerStatus{Peer: p, State: states[p.NodeID], SamoClanstvo: i >= poznatih, tailscaleOvdje: tailscaleOvdje}
		ps.Program, ps.Gradnja = ps.State.Program, ps.State.Gradnja
		ps.RazlicitProgram = razlicitProgram(st.Program, ps.State)
		popuniClanstvo(&ps, members, errClanovi != nil)
		switch {
		case ps.State.LastOK == nil:
			ps.Reachability = "never"
		case now.Sub(*ps.State.LastOK) <= 2*every+30*time.Second:
			// Nedavna uspješna razmjena znači da je na mreži, i kad ga ovaj
			// čvor ne može nazvati: laptop u uredu sam zove kroz tunel, a
			// kućna adresa mu je nedostupna.
			ps.Reachability = "online"
			ps.SamoDolazi = samoDolazi(ps.State)
			st.Online++
		default:
			ps.Reachability = "offline"
		}
		if len(ps.State.Frontier) > 0 {
			if delta, err := s.rec.Delta(ctx, ps.State.Frontier, ps.wantsOf(), NajviseVerzijaPoRazmjeni); err == nil {
				ps.Backlog = len(delta)
			}
		}
		if ps.State.LastOK != nil && (st.LastOK == nil || ps.State.LastOK.After(*st.LastOK)) {
			t := *ps.State.LastOK
			st.LastOK = &t
		}
		st.Peers = append(st.Peers, ps)
	}
	st.Total = len(st.Peers)
	sort.SliceStable(st.Peers, func(i, j int) bool {
		rank := map[string]int{"online": 0, "offline": 1, "never": 2}
		if rank[st.Peers[i].Reachability] != rank[st.Peers[j].Reachability] {
			return rank[st.Peers[i].Reachability] < rank[st.Peers[j].Reachability]
		}
		return st.Peers[i].Name < st.Peers[j].Name
	})

	if lan && s.ports.Discovery > 0 {
		if found, err := s.Discover(ctx, 1200*time.Millisecond); err == nil {
			st.LanDiscovered = found
		}
	}

	st.Upozorenja = append(s.alerts(st, every, now), upozorenjeClanstavaNecitljivih(st, errClanovi)...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjaNecitljivih(ctx)...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjeNeispravnih()...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjaSata(st, now)...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjeNasihIspred(st, s.satUpisa())...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjaRokova(ctx, clanovi)...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjaKljucaMreze(ctx)...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjaOpozivaPrimatelja(ctx)...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjaNakonOpoziva(ctx)...)
	st.Upozorenja = append(st.Upozorenja, s.upozorenjaOpozvanihOvdje(ctx)...)
	return st, nil
}

// procitajClanoveZaPlocu čita popis članstava za nadzornu ploču; kad čitanje
// ne uspije, zapisuje grešku u dnevnik programa i vraća je za upozorenje ploče
func (s *Service) procitajClanoveZaPlocu(ctx context.Context) (map[string]Member, []Member, error) {
	members := map[string]Member{}
	clanovi, err := s.ListMembers(ctx)
	if err != nil {
		log.Printf("razmjena: popis članstava se ne da pročitati: %v", err)
		return members, nil, err
	}
	for _, m := range clanovi {
		members[m.DeviceID] = m
	}
	return members, clanovi, nil
}

// upozorenjeClanstavaNecitljivih javlja na ploči mreže da se popis članstava
// nije dao pročitati, umjesto lažnih upozorenja da računala nisu članovi
func upozorenjeClanstavaNecitljivih(st *Status, err error) []Upozorenje {
	if st.Network == nil || err == nil {
		return nil
	}
	return []Upozorenje{{Vrsta: UpozorenjeClanstvaNecitljiva}}
}

// popuniClanstvo postavlja podatke članstva za jedno računalo na ploči; kad
// se popis članstava ili članstvo tog računala nije dalo pročitati, označava
// da se članstvo ne zna
func popuniClanstvo(ps *PeerStatus, members map[string]Member, nepoznato bool) {
	if nepoznato {
		ps.ClanstvoNepoznato = true
		ps.Clanstvo = Nevazenje{ZastoNevazi: NevaziClanstvoNecitljivo}
		return
	}
	if m, ok := members[ps.NodeID]; ok {
		ps.Member, ps.Clanstvo, ps.RokClanstva = m.Valid, m.Nevazenje, &m.Rok
		ps.ClanstvoNepoznato = m.ZastoNevazi == NevaziClanstvoNecitljivo
		return
	}
	ps.Clanstvo = Nevazenje{ZastoNevazi: NevaziBezPotvrde}
}

// alerts su upozorenja o samoj razmjeni: mreža, računala, adrese i program
func (s *Service) alerts(st *Status, every time.Duration, now time.Time) []Upozorenje {
	if st.Network == nil {
		return []Upozorenje{{Vrsta: UpozorenjeBezMreze}}
	}
	if st.Total == 0 {
		return []Upozorenje{{Vrsta: UpozorenjeBezRacunala}}
	}
	var out []Upozorenje
	if !st.AutoSync {
		out = append(out, Upozorenje{Vrsta: UpozorenjeRucnaRazmjena})
	}
	if st.LastOK == nil {
		out = append(out, Upozorenje{Vrsta: UpozorenjeNijednaRazmjena})
	} else if now.Sub(*st.LastOK) > 3*every {
		out = append(out, Upozorenje{Vrsta: UpozorenjeDugoBezRazmjene, Kad: *st.LastOK})
	}
	self, err := s.SelfPeer(context.Background())
	return append(out, st.upozorenjaPopisa(err == nil && self.IsBootstrap, now)...)
}

// upozorenjaPopisa su upozorenja o računalima s popisa i o tome da nijedno
// nije stalno izloženo; izlozen je li to ovo računalo
func (st *Status) upozorenjaPopisa(izlozen bool, now time.Time) []Upozorenje {
	// izloženo računalo ne računa na drugo izloženo: onaj tko se ne javlja
	// nijednom inače bi ostao bez upozorenja na oba
	posrednik := !izlozen && st.izlozenoDrugo(true)
	var out []Upozorenje
	for _, p := range st.Peers {
		out = append(out, upozorenjaRacunala(p, st.Program, posrednik || izlozen && p.javljaSe(now))...)
	}
	if !izlozen && !st.izlozenoDrugo(false) {
		out = append(out, Upozorenje{Vrsta: UpozorenjeBezJavneAdrese})
	}
	return out
}

// izlozenoDrugo: na popisu je stalno izloženo računalo, a uz naMrezi je i na
// mreži
func (st *Status) izlozenoDrugo(naMrezi bool) bool {
	return slices.ContainsFunc(st.Peers, func(p PeerStatus) bool {
		return p.IsBootstrap && (!naMrezi || p.Reachability == "online")
	})
}

// upozorenjaRacunala su upozorenja o jednom drugom računalu; nas je
// izdanje programa ovog računala, a posrednik ide li razmjena s njim preko
// stalno izloženog čvora: drugog koji je na mreži, ili ovog ako mu se javlja
func upozorenjaRacunala(p PeerStatus, nas string, posrednik bool) []Upozorenje {
	ime := label(p.Peer)
	var out []Upozorenje
	if p.nijeClan() {
		out = append(out, Upozorenje{Vrsta: UpozorenjeNijeClan, Racunalo: ime, Clanstvo: p.Clanstvo})
	}
	out = append(out, upozorenjeNeOdgovara(p, ime)...)
	if p.nedostizan(posrednik) {
		out = append(out, Upozorenje{Vrsta: UpozorenjeBezAdrese, Racunalo: ime})
	}
	return append(out, upozorenjePrograma(p, ime, nas)...)
}

// upozorenjeNeOdgovara: računalo ne odgovara od tri neuspjela razgovora
// zaredom. Sirova greška nosi adrese, pa ide samo na stranicu
// Sinkronizacija, a ne ovamo.
func upozorenjeNeOdgovara(p PeerStatus, ime string) []Upozorenje {
	if p.State.Fails < 3 {
		return nil
	}
	u := Upozorenje{Vrsta: UpozorenjeNeOdgovara, Racunalo: ime, Broj: p.State.Fails}
	if p.State.LastOK != nil {
		u.Kad = *p.State.LastOK
	}
	return []Upozorenje{u}
}

// upozorenjePrograma: računalo radi na drugom izdanju programa (nas je
// izdanje ovog), ili je razgovaralo, a izdanje nije javilo
func upozorenjePrograma(p PeerStatus, ime, nas string) []Upozorenje {
	if nas == "" || p.State.Program == nas {
		return nil
	}
	if p.State.Program != "" {
		return []Upozorenje{{Vrsta: UpozorenjeDrugiProgram, Racunalo: ime, Program: p.State.Program, Nas: nas}}
	}
	if p.State.ProgramPoznat && p.State.LastOK != nil {
		return []Upozorenje{{Vrsta: UpozorenjeProgramBezIzdanja, Racunalo: ime, Nas: nas}}
	}
	return nil
}

// upozorenjeNeispravnih je upozorenje za ploču razmjene i pločicu na
// naslovnoj kad razmjena neke verzije ne šalje; nil kad takvih nema
func (s *Service) upozorenjeNeispravnih() []Upozorenje {
	n := 0
	s.neispravne.Range(func(_, _ any) bool {
		n++
		return true
	})
	if n == 0 {
		return nil
	}
	return []Upozorenje{{Vrsta: UpozorenjeNeispravniZapisi, Broj: n}}
}

func label(p Peer) string {
	if p.Name != "" {
		return p.Name
	}
	return p.NodeID
}

// razgovoriZaRedom razmjenjuje s čvorom dok god ima još: pun razgovor
// znači da ima još, pa se nastavlja odmah, ne za pet minuta. Zbog
// dodatnog koraka koji javi da ima još ide najviše NajviseDodatnih
// dodatnih razgovora (dalje). Mjesto pušta nakon svakog razgovora, da spor
// čvor s puno podataka ne zadrži ostale do kraja.
func (s *Service) razgovoriZaRedom(ctx context.Context, nodeID string, mjesta chan struct{}) (applied, sent, krugova int, err error) {
	zbogKoraka := 0
	var napredak napredakKruga
	for krugova < najviseKrugovaZaRedom && ctx.Err() == nil {
		a, sn, e := s.naMjestu(ctx, nodeID, mjesta)
		applied, sent, krugova, err = applied+a, sent+sn, krugova+1, e
		if !s.dalje(nodeID, a, sn, e, &zbogKoraka, &napredak) {
			break
		}
	}
	return applied, sent, krugova, err
}

// naMjestu obavi jedan razgovor s čvorom čim se oslobodi mjesto
func (s *Service) naMjestu(ctx context.Context, nodeID string, mjesta chan struct{}) (applied, sent int, err error) {
	select {
	case mjesta <- struct{}{}:
	case <-ctx.Done():
		return 0, 0, ctx.Err()
	}
	defer func() { <-mjesta }()
	return s.SyncWith(ctx, nodeID)
}

// dalje javlja treba li odmah još jedan razgovor: razgovor je bio pun ili
// skraćen, a krug nije ostao bez napretka (josVerzija), ili je dodatni
// korak javio da ima još, a ponavljanja zbog koraka još nije bilo
// NajviseDodatnih. Zapis koraka troši se uvijek.
func (s *Service) dalje(nodeID string, applied, sent int, err error, zbogKoraka *int, napredak *napredakKruga) bool {
	pun := s.josVerzija(nodeID, applied, sent, napredak)
	korak := s.imaJosKoraka(nodeID)
	switch {
	case err != nil:
		return false
	case pun:
		return true
	case korak && *zbogKoraka < s.najviseDodatnih():
		*zbogKoraka++
		return true
	}
	return false
}

// imaJosKoraka javlja da je dodatni korak u zadnjoj razmjeni s čvorom
// javio da ima još
func (s *Service) imaJosKoraka(nodeID string) bool {
	v, ok := s.josKoraka.LoadAndDelete(nodeID)
	return ok && v.(bool)
}

// imaJos javlja da je zadnja razmjena s čvorom poslala skraćenu deltu
// (ograda veličine poruke), pa ostatak treba poslati odmah
func (s *Service) imaJos(nodeID string) bool {
	v, ok := s.josIma.LoadAndDelete(nodeID)
	return ok && v.(bool)
}
