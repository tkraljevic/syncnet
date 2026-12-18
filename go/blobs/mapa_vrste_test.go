package blobs

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// uMjesecu je put datoteke ime u mapi korijen/mapa/<mjesec>, za mjesec
// prije upisa ili sada, ovisno gdje datoteka jest: upis koji padne na
// prijelaz mjeseca u UTC-u ide u novi mjesec
func uMjesecu(korijen, mapa, ime string, prije time.Time) string {
	put := filepath.Join(korijen, mapa, prije.UTC().Format("2006-01"), ime)
	if _, err := os.Stat(put); err != nil {
		if sad := filepath.Join(korijen, mapa, time.Now().UTC().Format("2006-01"), ime); sad != put {
			if _, err := os.Stat(sad); err == nil {
				return sad
			}
		}
	}
	return put
}

// Vrstu koju aplikacija nije prijavila spremište sprema u ostalo, bez
// nastavka, kao i svaku vrstu koju ne zna; samo od sebe zna samo PDF, JPEG i
// PNG. Kad aplikacija vrstu prijavi, novi sadržaj te vrste ide u njezinu
// mapu s nastavkom, a sadržaj koji je već upisan ostaje gdje jest i čita se
// kao prije.
func TestNeprijavljenaVrstaIdeUOstalo(t *testing.T) {
	if vrste := slices.Sorted(maps.Keys(zadaneMape())); !slices.Equal(vrste, []string{"application/pdf", "image/jpeg", "image/png"}) {
		t.Errorf("spremište samo od sebe zna vrste %q, treba samo PDF, JPEG i PNG", vrste)
	}

	s, put := otvoriNaDisku(t)
	ctx := context.Background()
	const vrsta = "application/x-primjer"
	prije := time.Now()

	prvi := []byte("prvi sadržaj neprijavljene vrste")
	o1, err := s.Upisi(ctx, vrsta, prvi, "ovdje")
	if err != nil {
		t.Fatal(err)
	}
	staro := uMjesecu(MapaUz(put), "ostalo", o1, prije)
	if b, err := os.ReadFile(staro); err != nil || !bytes.Equal(b, prvi) {
		t.Fatalf("neprijavljena vrsta nije u %s: %q, %v", staro, b, err)
	}

	if err := s.PostaviMapuVrste(vrsta, "primjeri", ".bin"); err != nil {
		t.Fatal(err)
	}
	drugi := []byte("drugi sadržaj, nakon prijave")
	o2, err := s.Upisi(ctx, vrsta, drugi, "ovdje")
	if err != nil {
		t.Fatal(err)
	}
	novo := uMjesecu(MapaUz(put), "primjeri", o2+".bin", prije)
	if b, err := os.ReadFile(novo); err != nil || !bytes.Equal(b, drugi) {
		t.Errorf("prijavljena vrsta nije u %s: %q, %v", novo, b, err)
	}
	if b, _, err := s.Citaj(ctx, o1); err != nil || !bytes.Equal(b, prvi) {
		t.Errorf("sadržaj upisan prije prijave: %q, %v", b, err)
	}
	if _, err := os.Stat(staro); err != nil {
		t.Errorf("sadržaj upisan prije prijave promijenio je mjesto: %v", err)
	}

	// prijava bez nastavka: ime datoteke je samo otisak
	const bez = "application/x-bez-nastavka"
	if err := s.PostaviMapuVrste(bez, "bez-nastavka", ""); err != nil {
		t.Fatal(err)
	}
	treci := []byte("sadržaj vrste bez nastavka")
	o3, err := s.Upisi(ctx, bez, treci, "ovdje")
	if err != nil {
		t.Fatal(err)
	}
	if na := uMjesecu(MapaUz(put), "bez-nastavka", o3, prije); !postoji(na) {
		t.Errorf("vrsta bez nastavka nije u %s", na)
	}
}

func postoji(put string) bool {
	_, err := os.Stat(put)
	return err == nil
}

// Mapa vrste je jedno ime od malih slova, brojki i crtice, a nastavak točka
// i takvo ime, isto na svakom sustavu; inače se prijava odbija i ne mijenja
// ništa
func TestMapaVrsteOdbijaNeispravno(t *testing.T) {
	s, _ := otvoriNaDisku(t)
	for _, p := range [][3]string{
		{"", "primjeri", ".bin"},
		{"application/x-primjer", "", ".bin"},
		{"application/x-primjer", ".", ".bin"},
		{"application/x-primjer", "..", ".bin"},
		{"application/x-primjer", "a/b", ".bin"},
		{"application/x-primjer", `a\b`, ".bin"},
		{"application/x-primjer", "/primjeri", ".bin"},
		{"application/x-primjer", "primjeri", "bin"},
		{"application/x-primjer", "primjeri", "."},
		{"application/x-primjer", "primjeri", ".tar.gz"},
		{"application/x-primjer", "primjeri", "./x"},
		// imena koja Windows ne da ili mijenja
		{"application/x-primjer", "primjeri", ". "},
		{"application/x-primjer", "primjeri", ".COP"},
		{"application/x-primjer", "Primjeri", ".bin"},
		{"application/x-primjer", "NUL", ".bin"},
		{"application/x-primjer", "nul", ".bin"},
		{"application/x-primjer", "com1", ".bin"},
		{"application/x-primjer", "c:", ".bin"},
		{"application/x-primjer", "a b", ".bin"},
		{"application/x-primjer", "primjeri.", ".bin"},
	} {
		if err := s.PostaviMapuVrste(p[0], p[1], p[2]); err == nil {
			t.Errorf("%q: prijava bez greške", p)
		}
	}
	rel, err := s.noviPut("application/x-primjer", Otisak([]byte("x")), time.Now())
	if err != nil || filepath.Dir(filepath.Dir(filepath.FromSlash(rel))) != "ostalo" {
		t.Errorf("nakon odbijenih prijava vrsta ide u %q (%v), treba ostalo", rel, err)
	}
}
