package sync

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Vrijednost koja nije moguće vrijeme je kao da polja nema: ostatak granice
// se pročita, a dalje se ne prenosi.
func TestSatGraniceCita(t *testing.T) {
	for vrijednost, zelim := range map[string]satPosiljatelja{
		"1760000000000": 1760000000000, "1": 1, "253402300799999": najveciSat,
		"0": 0, "-1": 0, "253402300800000": 0, "99999999999999999999": 0, "1.5": 0, "1e12": 0,
		"null": 0, `"1760000000000"`: 0, "true": 0, "{}": 0, "[1]": 0,
	} {
		var m frontierMsg
		if err := json.Unmarshal([]byte(`{"frontier":{"a":"1"},"program":"x","sat":`+vrijednost+`,"uloge":["izdaje"]}`), &m); err != nil {
			t.Errorf("%s: %v", vrijednost, err)
			continue
		}
		if m.Sat != zelim || m.Program != "x" || m.Frontier["a"] != "1" || len(m.Uloge) != 1 || m.Dodatno != nil {
			t.Errorf("%s: %+v", vrijednost, m)
		}
		b, err := json.Marshal(m)
		if ima := strings.Contains(string(b), `"sat":`); err != nil || ima != (zelim != 0) {
			t.Errorf("%s: zapisano %s, %v", vrijednost, b, err)
		}
	}
	// kao i za druga polja, vrijedi zadnje, i drukčije napisano
	for zapis, zelim := range map[string]satPosiljatelja{
		`{"SAT":7}`: 7, `{"sat":7,"sat":8}`: 8, `{"sat":7,"Sat":null}`: 0, `{"sat":7,"sat":"x"}`: 0, `{"sat":-0}`: 0,
	} {
		var m frontierMsg
		if err := json.Unmarshal([]byte(zapis), &m); err != nil || m.Sat != zelim {
			t.Errorf("%s: %d, %v", zapis, m.Sat, err)
		}
	}
	for vrijeme, zelim := range map[time.Time]satPosiljatelja{
		{}: 0, time.UnixMilli(5): 5, time.UnixMilli(-5): 0, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC): 0,
	} {
		if got := satIz(vrijeme); got != zelim {
			t.Errorf("sat %v: %d", vrijeme, got)
		}
	}
}

// Vektori: granica bez sata, sa satom i s nemogućim satom, koja vrijedi kao
// da sata nema. Zajednički vektori imaju iste poruke.
func TestVektoriSataGranice(t *testing.T) {
	citaj := func(datoteka string) (v vektoriRazgovora) {
		t.Helper()
		b, err := os.ReadFile(datoteka)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := citaj(datotekaVektoraRazgovora)
	if z := citaj("../../vektori/vektori-razgovora.json"); z.Granica != v.Granica || z.GranicaSaSatom != v.GranicaSaSatom || z.GranicaNemoguciSat != v.GranicaNemoguciSat {
		t.Error("zajednički vektori imaju druge granice")
	}
	for _, p := range []struct {
		redak, ponovno string
		sat            satPosiljatelja
	}{
		{v.Granica, v.Granica, 0}, {v.GranicaSaSatom, v.GranicaSaSatom, 1_760_000_000_000}, {v.GranicaNemoguciSat, v.Granica, 0},
	} {
		var e syncnet.Envelope
		var m frontierMsg
		if err := errors.Join(json.Unmarshal([]byte(p.redak), &e), e.Decode(&m)); err != nil {
			t.Fatal(err)
		}
		if got := redakPoruke(t, v.Posiljatelj, kindFrontier, m); m.Sat != p.sat || got != p.ponovno {
			t.Errorf("sat %d, ponovno zapisano\n%s", m.Sat, got)
		}
	}
}

// Sat ide samo uz granicu: nije u znanju, koje ide i u pozdrav WEB synca, a
// aplikacija pod tim imenom ne može prijaviti svoje polje.
func TestSatSamoUzGranicu(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	if b, err := json.Marshal(s.mojeZnanje(ctxRub)); err != nil || strings.Contains(string(b), `"sat"`) {
		t.Errorf("znanje: %s, %v", b, err)
	}
	// čvor 0.0.38 pročita sve svoje kao da sata nema
	b, err := json.Marshal(frontierMsg{Frontier: map[string]string{"a": "1"}, Wants: &Wants{All: true}, Program: "x", Gradnja: "y", Sat: 7})
	if err != nil {
		t.Fatal(err)
	}
	var stara granica0038
	if err := json.Unmarshal(b, &stara); err != nil || !reflect.DeepEqual(stara, granica0038{Frontier: map[string]string{"a": "1"}, Wants: &Wants{All: true}, Program: "x", Gradnja: "y"}) {
		t.Errorf("0.0.38 iz %s pročita %+v, %v", b, stara, err)
	}
	if err := s.PrijaviPoljeZnanja(probnoPolje("sat", "1")); err == nil {
		t.Error("polje aplikacije smije se zvati kao sat granice")
	}
	if razlika := time.Since(s.mojSat()).Abs(); razlika > time.Minute {
		t.Errorf("javljeni sat odstupa %v", razlika)
	}
}

// ishodUzSat je sve što razgovor dvaju računala ostavi iza sebe
type ishodUzSat struct {
	primljeno, poslano   [4]int
	zapisiA, zapisiB     []string
	granicaA, granicaB   []string
	trazenjaA, trazenjaB int
	istoStanje           bool // treći razgovor kreće iz istog stanja kao drugi
}

// Koliko god se satovi razlikovali, razgovor primi, odbije i upiše isto. O
// razlici javljaju oba računala.
func TestRazgovorNeOvisiOSatu(t *testing.T) {
	probaj := func(pomak time.Duration) (ishodUzSat, []Upozorenje, []Upozorenje) {
		t.Helper()
		a := rubnaMreza(t, "ured-a")
		b := rubniCvor(t, "laptop-b")
		primiIzravno(t, a, b)
		b.satGranice = func() time.Time { return time.Now().Add(pomak) }
		sada := time.Now()
		upisi := func(s *Service, ime string, kad time.Time, n int) {
			t.Helper()
			v := verzijaProbe(oznakaVremena(kad, n), s.node.ID, ime)
			if _, err := s.db.Exec(`INSERT INTO record_versions (version_id, entity, entity_id, node_id, payload, created_at, schema_version, channel) VALUES (?, ?, ?, ?, ?, ?, 1, '')`,
				v.VersionID, v.Entity, v.EntityID, v.NodeID, string(v.Payload), v.CreatedAt); err != nil {
				t.Fatal(err)
			}
		}
		upisi(a, "iz-a", sada.Add(-time.Hour), 1)
		upisi(b, "iz-b", sada.Add(-time.Hour), 2)
		upisi(a, "iz-a-kasnije", sada.Add(time.Hour), 3)
		var o ishodUzSat
		var p, z ishodRazgovora
		var otisci []string
		for i := range 2 {
			p, z = razgovaraj(t, b, a)
			o.primljeno[2*i], o.primljeno[2*i+1] = p.applied, z.applied
			o.poslano[2*i], o.poslano[2*i+1] = p.sent, z.sent
			otisci = append(otisci, p.theirs.otisak)
		}
		p, _ = razgovaraj(t, b, a)
		o.istoStanje = p.theirs.otisak == otisci[1]
		biljezi := func(s, drugi *Service, i ishodRazgovora) []Upozorenje {
			s.noteSync(ctxRub, &Peer{NodeID: drugi.node.ID}, ishodRazmjene(i.applied, i.sent, i.theirs, nil, nil, 0, nil))
			return s.upozorenjaSata(&Status{Peers: []PeerStatus{{Peer: Peer{NodeID: drugi.node.ID}}}}, time.Now())
		}
		stanje := func(s *Service) (zapisi, kljucevi []string, trazenja int) {
			for _, v := range sadrzajKnjige(t, s) {
				zapisi = append(zapisi, strings.Join(strings.SplitN(v, "|", 4)[:3], "|"))
			}
			slices.Sort(zapisi)
			g, err := s.rec.Frontier(ctxRub)
			if err != nil {
				t.Fatal(err)
			}
			for k := range g {
				kljucevi = append(kljucevi, k)
			}
			slices.Sort(kljucevi)
			return zapisi, kljucevi, len(s.pocetakRupa(ctxRub).trazim(s.wantsFunc(ctxRub, &Wants{All: true})))
		}
		o.zapisiA, o.granicaA, o.trazenjaA = stanje(a)
		o.zapisiB, o.granicaB, o.trazenjaB = stanje(b)
		return o, biljezi(a, b, z), biljezi(b, a, p)
	}
	redovno, uA, uB := probaj(0)
	if !redovno.istoStanje || len(redovno.zapisiB) == 0 || len(redovno.zapisiA) != len(redovno.zapisiB)+1 {
		t.Fatalf("polazno: %+v", redovno)
	}
	if len(uA)+len(uB) != 0 {
		t.Errorf("uz iste satove: %+v %+v", uA, uB)
	}
	for _, pomak := range []time.Duration{72 * time.Hour, -72 * time.Hour} {
		o, uA, uB := probaj(pomak)
		if !reflect.DeepEqual(o, redovno) {
			t.Errorf("pomak %v:\n%+v\nbez pomaka\n%+v", pomak, o, redovno)
		}
		for ime, p := range map[string]struct {
			u     []Upozorenje
			zelim time.Duration
		}{"laptop-b": {uA, -pomak}, "ured-a": {uB, pomak}} {
			if len(p.u) != 1 || p.u[0].Vrsta != UpozorenjeSatRazlika || p.u[0].Racunalo != ime || (p.u[0].Razlika-p.zelim).Abs() > time.Minute {
				t.Errorf("pomak %v, uz %s: %+v", pomak, ime, p.u)
			}
		}
	}
}

// Ploča javlja razliku satova samo dok je ima. Kad se satovi slažu, a
// verzije i dalje stižu iz budućnosti, kaže da treba ponovno pokrenuti
// program; bez javljenog sata ostaje upozorenje da sat odstupa.
func TestUpozorenjeORazliciSatova(t *testing.T) {
	sada := time.Now()
	razlika := func(d time.Duration) syncOutcome { return syncOutcome{sat: razlikaSata{ispred: d, poznata: true}} }
	for _, p := range []struct {
		opis   string
		kasni  bool
		ishodi []syncOutcome
		nakon  time.Duration
		zelim  string
	}{
		{"satovi se slažu", false, []syncOutcome{razlika(time.Second)}, 0, ""},
		{"točno na granici", false, []syncOutcome{razlika(ledger.NajviseUnaprijed)}, 0, ""},
		{"ispred", false, []syncOutcome{razlika(6 * time.Minute)}, 0, "sat_razlika 6m0s"},
		{"iza", false, []syncOutcome{razlika(-6 * time.Minute)}, 0, "sat_razlika -6m0s"},
		{"razlika zamijeni staro upozorenje", true, []syncOutcome{razlika(-time.Hour)}, 0, "sat_razlika -1h0m0s"},
		{"sat ispravljen, program nije ponovno pokrenut", true, []syncOutcome{razlika(-time.Hour), razlika(0)}, 0, "stari_sat"},
		{"sat ispravljen, razlika točno na granici", true, []syncOutcome{razlika(-ledger.NajviseUnaprijed)}, 0, "stari_sat"},
		{"bez javljenog sata", true, []syncOutcome{{}}, 0, "sat_odstupa"},
		{"drugo računalo prestalo je javljati", false, []syncOutcome{razlika(time.Hour), {}}, 0, ""},
		{"razgovor pao prije granice", false, []syncOutcome{razlika(time.Hour), {err: errors.New("veza")}}, 0, "sat_razlika 1h0m0s"},
		{"razgovor pao nakon granice", false, []syncOutcome{{err: errors.New("veza"), sat: razlikaSata{time.Hour, true}}}, 0, "sat_razlika 1h0m0s"},
		{"dugo nakon razgovora", true, []syncOutcome{razlika(time.Hour)}, satOdstupaDo + time.Minute, ""},
	} {
		s := &Service{}
		if p.kasni {
			s.satiDrugih.zapamti("cvor-a", sada)
		}
		for _, o := range p.ishodi {
			s.zapamtiSat("cvor-a", o)
			s.zapamtiSat("nepoznat", o)
		}
		var got string
		st := &Status{Peers: []PeerStatus{{Peer: Peer{NodeID: "cvor-a", Name: "Čvor A"}}, {Peer: Peer{NodeID: "laptop-c"}}}}
		u := s.upozorenjaSata(st, sada.Add(p.nakon))
		if len(u) > 0 {
			got = string(u[0].Vrsta)
			if u[0].Razlika != 0 {
				got += fmt.Sprint(" ", u[0].Razlika)
			}
		}
		if len(u) > 1 || got != p.zelim || len(u) == 1 && u[0].Racunalo != "Čvor A" {
			t.Errorf("%s: %+v, očekivano %q", p.opis, u, p.zelim)
		}
	}
}

// Zapisi o razlici satova ne gomilaju se
func TestRazlikeSatovaOtpadnu(t *testing.T) {
	var z satiDrugih
	sada := time.Now()
	z.zapamtiRazliku("a", razlikaSata{time.Hour, true}, sada)
	z.zapamtiRazliku("b", razlikaSata{time.Hour, true}, sada.Add(satOdstupaDo+time.Second))
	if len(z.razlike) != 1 {
		t.Errorf("zapamćeno %d", len(z.razlike))
	}
}

// Ovo računalo kaže da ga treba ponovno pokrenuti kad mu je vrijeme knjige
// ispred sata više nego što drugi podnose
func TestUpozorenjeStarogSata(t *testing.T) {
	sat := time.Now()
	for knjiga, javi := range map[time.Duration]bool{-time.Hour: false, 0: false, ledger.NajviseUnaprijed: false, ledger.NajviseUnaprijed + time.Millisecond: true, 48 * time.Hour: true} {
		u := upozorenjeStarogSata(sat.Add(knjiga), sat)
		if (len(u) == 1) != javi || javi && (u[0].Vrsta != UpozorenjeStariSat || u[0].Racunalo != "") {
			t.Errorf("knjiga %v ispred sata: %+v", knjiga, u)
		}
	}
	if u := (&Service{}).upozorenjaSata(&Status{}, ledger.Sada().Add(-time.Hour)); len(u) != 1 || u[0].Vrsta != UpozorenjeStariSat {
		t.Errorf("ploča: %+v", u)
	}
}
