package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tkraljevic/syncnet/go/blobs"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Delta se reže kad bi poruka prešla ogradu u bajtovima: šalje se početak,
// a ostatak sljedećim razgovorom. Unutar ključa redom nastanka, pa granica
// primatelja ne preskače ništa; prva verzija ide i kad je sama veća.
func TestDeltaSeRezePoBajtovima(t *testing.T) {
	var delta []ledger.Version
	for i := 0; i < 10; i++ {
		delta = append(delta, ledger.Version{VersionID: oznakaBroj(i), NodeID: "server", Entity: "postaje", EntityID: "s1",
			Payload: json.RawMessage(`"` + strings.Repeat("x", 1000) + `"`)})
	}
	jedna, _ := json.Marshal(delta[0])
	ograda := 3*len(jedna) + 10
	rez, neispravne, skraceno := ogradiDeltu(delta, ograda)
	if len(rez) != 3 || len(neispravne) != 0 || !skraceno {
		t.Fatalf("odrezano na %d verzija (skraćeno %v, neispravnih %d), očekivano 3", len(rez), skraceno, len(neispravne))
	}
	if b, _ := json.Marshal(deltaMsg{Versions: rez}); len(b) > ograda+100 {
		t.Errorf("poruka %d B prelazi ogradu %d B", len(b), ograda)
	}
	if g := pomakniGranicu(nil, rez); g["server"] != oznakaBroj(2) {
		t.Errorf("granica nakon odrezane delte: %v", g)
	}
	if rez, _, skraceno := ogradiDeltu(delta, 10); len(rez) != 1 || !skraceno {
		t.Errorf("prva verzija mora proći i kad je sama veća od ograde: %d", len(rez))
	}
	if rez, _, skraceno := ogradiDeltu(delta, 1<<20); len(rez) != len(delta) || skraceno {
		t.Errorf("delta ispod ograde je odrezana: %d", len(rez))
	}
}

// Verzija koja se ne da zapisati kao JSON ili nema identifikator zapisa ne
// ide u deltu, nego se vraća zasebno; ostale idu, i ona ne skraćuje deltu ni
// ne broji se u ogradu. Kad je takva prva, prva ispravna i dalje ide i kad
// je sama veća od ograde.
func TestDeltaPreskaceNeispravnuVerziju(t *testing.T) {
	ispravna := func(n int) ledger.Version {
		return ledger.Version{VersionID: oznakaBroj(n), NodeID: "server", Entity: "postaje", EntityID: fmt.Sprint("s", n), Payload: json.RawMessage(`"` + strings.Repeat("x", 1000) + `"`)}
	}
	pokvarena := func(n int) ledger.Version {
		return ledger.Version{VersionID: oznakaBroj(n), NodeID: "server", Entity: "postaje", EntityID: fmt.Sprint("s", n), Payload: json.RawMessage("nije json")}
	}
	bezZapisa := ispravna(2)
	bezZapisa.EntityID = ""
	delta := []ledger.Version{pokvarena(0), ispravna(1), bezZapisa, ispravna(3)}

	rez, neispravne, skraceno := ogradiDeltu(delta, 1<<20)
	if len(rez) != 2 || rez[0].VersionID != oznakaBroj(1) || rez[1].VersionID != oznakaBroj(3) || skraceno {
		t.Errorf("poslano %+v, skraćeno %v", rez, skraceno)
	}
	if len(neispravne) != 2 || neispravne[0].VersionID != oznakaBroj(0) || neispravne[1].VersionID != oznakaBroj(2) {
		t.Errorf("neispravne: %+v", neispravne)
	}
	if b, err := json.Marshal(deltaMsg{Versions: rez}); err != nil || len(b) == 0 {
		t.Errorf("poruka s ostalim verzijama se ne da zapisati: %v", err)
	}

	rez, neispravne, skraceno = ogradiDeltu(delta, 10)
	if len(rez) != 1 || rez[0].VersionID != oznakaBroj(1) || len(neispravne) != 2 || !skraceno {
		t.Errorf("uz malu ogradu: poslano %d, neispravnih %d, skraćeno %v", len(rez), len(neispravne), skraceno)
	}
	if rez, neispravne, skraceno := ogradiDeltu(delta[:1], 10); len(rez) != 0 || len(neispravne) != 1 || skraceno {
		t.Errorf("samo neispravna: poslano %d, neispravnih %d, skraćeno %v", len(rez), len(neispravne), skraceno)
	}
}

// oznakaBroj je oznaka verzije ispravnog oblika s rednim brojem n na kraju:
// oznake rastu s n
func oznakaBroj(n int) string { return fmt.Sprintf("0190a000-0000-7000-8000-%012d", n) }

// Sadržaj veći od ograde poruke ne šalje se ni sam; manji uz njega ide.
func TestPrevelikSadrzajSeNeSalje(t *testing.T) {
	stara := najveciSadrzajUPoruci
	najveciSadrzajUPoruci = 1 << 10
	defer func() { najveciSadrzajUPoruci = stara }()

	ctx := context.Background()
	sp, err := blobs.Otvori(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Zatvori()
	golem, err := sp.Upisi(ctx, "application/pdf", []byte(strings.Repeat("g", 2<<10)), "ovdje")
	if err != nil {
		t.Fatal(err)
	}
	malen, err := sp.Upisi(ctx, "application/pdf", []byte("malen"), "ovdje")
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{}
	s.SetSpremiste(sp)
	stavke := s.sadrzajZa(ctx, []string{golem, malen}, nil)
	if len(stavke) != 1 || stavke[0].Otisak != malen {
		t.Fatalf("poslano: %d stavki", len(stavke))
	}
}

// Upozorenje o verzijama koje razmjena ne šalje: broj i riječ uz njega
// slažu se, a svaka se verzija u dnevnik zapiše samo jednom, s entitetom i
// oznakom verzije. Upozorenje čita korisnik, pa u njemu nema imena tablice
// ni oznake verzije, nego kaže što učiniti.
func TestUpozorenjeONeispravnimVerzijama(t *testing.T) {
	s := rubniCvor(t, "laptop-a")
	dnevnik := brojiDnevnik(t, "ne šalje se drugim čvorovima")
	if u := s.upozorenjeNeispravnih(); u != nil {
		t.Fatalf("upozorenje bez neispravnih verzija: %+v", u)
	}
	s.zabiljeziNeispravne([]ledger.Version{{VersionID: "0002", Entity: "postaje"}})
	if u := s.upozorenjeNeispravnih(); len(u) != 1 || u[0].Vrsta != UpozorenjeNeispravniZapisi || u[0].Broj != 1 {
		t.Errorf("jedna verzija: %+v", u)
	}
	if n, zadnji := dnevnik.broj(); n != 1 || !strings.Contains(zadnji, `"0002" ("postaje") u knjizi nema oznaku, entitet ili identifikator zapisa`) {
		t.Errorf("dnevnik: %d redaka, zadnji %q", n, zadnji)
	}
	var vise []ledger.Version
	for i := 1; i <= 7; i++ {
		vise = append(vise, ledger.Version{VersionID: fmt.Sprintf("%04d", i), Entity: "postaje"})
	}
	s.zabiljeziNeispravne(vise)
	u := s.upozorenjeNeispravnih()
	if len(u) != 1 || u[0].Vrsta != UpozorenjeNeispravniZapisi || u[0].Broj != 7 {
		t.Errorf("sedam verzija: %+v", u)
	}
	if n, _ := dnevnik.broj(); n != 7 {
		t.Errorf("u dnevniku %d redaka, očekivano 7", n)
	}
}
