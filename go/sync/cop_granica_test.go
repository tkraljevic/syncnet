package sync

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"testing"
)

// Prvi dio troši granicu; drugi više ne stane u ostatak (odbije ga već
// zaglavlje); treći točno popuni ostatak i čita se cijeli. Da čitač broji
// stvarne bajtove, a ne zaglavlje, pokazuje drugi dio testa.
func TestGranicaCopaBrojiProcitano(t *testing.T) {
	const poruka = "datoteke uvoza zajedno su veće od 1 MB kad se raspakiraju"
	prvi := bytes.Repeat([]byte("a"), 600_000)
	drugi := bytes.Repeat([]byte("b"), 500_000)
	treci := bytes.Repeat([]byte("c"), 1<<20-len(prvi))

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, d := range []struct {
		ime string
		b   []byte
	}{{"prvi", prvi}, {"drugi", drugi}, {"treci", treci}} {
		w, err := zw.Create(d.ime)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(d.b); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	dio := func(ime string) *zip.File {
		for _, f := range z.File {
			if f.Name == ime {
				return f
			}
		}
		t.Fatalf("nema dijela %s", ime)
		return nil
	}
	procitaj := func(g *granicaCopa, ime string) ([]byte, error) {
		rc, err := g.otvoriDio(dio(ime))
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(rc)
	}

	g := novaGranicaCopa(1 << 20)
	if b, err := procitaj(g, "prvi"); err != nil || len(b) != len(prvi) {
		t.Fatalf("prvi dio: %d bajtova, %v", len(b), err)
	}
	if _, err := procitaj(g, "drugi"); err == nil || err.Error() != poruka {
		t.Errorf("drugi dio preko ostatka: %v", err)
	}
	if b, err := procitaj(g, "treci"); err != nil || len(b) != len(treci) {
		t.Errorf("dio koji točno popuni ostatak: %d bajtova, %v", len(b), err)
	}

	// Čitač sam broji, ne gleda zaglavlje: od toka koji je za jedan bajt
	// duži od granice ne da nijedan bajt preko granice.
	g = novaGranicaCopa(1 << 20)
	c := &citacCopa{rc: io.NopCloser(bytes.NewReader(make([]byte, 1<<20+1))), g: g}
	b, err := io.ReadAll(c)
	if err == nil || err.Error() != poruka {
		t.Errorf("tok za bajt duži od granice: %v", err)
	}
	if len(b) > 1<<20 {
		t.Errorf("pročitano %d bajtova, a granica je %d", len(b), 1<<20)
	}
	c = &citacCopa{rc: io.NopCloser(bytes.NewReader(make([]byte, 1<<20))), g: novaGranicaCopa(1 << 20)}
	if b, err := io.ReadAll(c); err != nil || len(b) != 1<<20 {
		t.Errorf("tok točno do granice: %d bajtova, %v", len(b), err)
	}
}

// Potpis zaglavlja koji prelazi preko granice dvaju čitanja (1 MiB) broji
// se točno jednom, gdje god da počne.
func TestBrojStavkiCopaNaGraniciCitanja(t *testing.T) {
	for _, pomak := range []int{-4, -3, -2, -1, 0} {
		b := make([]byte, 2*velicinaCitanjaCopa+100)
		copy(b[velicinaCitanjaCopa+pomak:], potpisZaglavljaCopa)
		r := bytes.NewReader(b)
		if err := provjeriBrojStavkiCopa(r, int64(len(b)), 1); err != nil {
			t.Errorf("potpis na %d od granice čitanja, jedna stavka smije: %v", pomak, err)
		}
		err := provjeriBrojStavkiCopa(r, int64(len(b)), 0)
		if err == nil || err.Error() != "u arhivi je previše datoteka: smije ih imati najviše 0" {
			t.Errorf("potpis na %d od granice čitanja, nijedna stavka ne smije: %v", pomak, err)
		}
	}
	if string(potpisZaglavljaCopa) != "PK\x01\x02" {
		t.Errorf("potpis zaglavlja je %q", potpisZaglavljaCopa)
	}
}

// citacSGreskom je ZIP koji se ne da pročitati, kao kad disk javi grešku.
type citacSGreskom struct{ err error }

func (c citacSGreskom) ReadAt([]byte, int64) (int, error) { return 0, c.err }

// Greška čitanja vraća se pozivatelju; brojanje stavki ne smije zapeti u
// petlji kad čitanje ništa ne da.
func TestBrojStavkiCopaGreskaCitanja(t *testing.T) {
	greska := errors.New("disk se ne da pročitati")
	err := provjeriBrojStavkiCopa(citacSGreskom{greska}, 2*velicinaCitanjaCopa, 10)
	if !errors.Is(err, greska) {
		t.Errorf("greška čitanja: %v", err)
	}
}
