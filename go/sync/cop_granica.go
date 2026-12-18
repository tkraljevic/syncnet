package sync

// Ograda za ZIP .cop paketa: koliko stavki ZIP smije imati i koliko
// raspakiranih bajtova smije dati jedno čitanje paketa. ZIP od nekoliko MB
// zna se raspakirati u mnogo puta više, pa se broje stvarno pročitani
// bajtovi; veličina iz zaglavlja dijela je samo brza provjera prije čitanja.
//
// Tekst poruka se ne mijenja: korisnik ih već vidi u ovom obliku.

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
)

// granicaCopa je ostatak raspakiranih bajtova koje čitanje paketa još smije
// pročitati. Ista granica ide kroz sve dijelove jednog čitanja; nije za
// istodobnu upotrebu.
type granicaCopa struct {
	bajtova, najviseBajtova int64
}

// novaGranicaCopa je granica od najviše bajtova.
func novaGranicaCopa(bajtova int64) *granicaCopa {
	return &granicaCopa{bajtova: bajtova, najviseBajtova: bajtova}
}

func (g *granicaCopa) preveliko() error {
	return fmt.Errorf("datoteke uvoza zajedno su veće od %d MB kad se raspakiraju", g.najviseBajtova>>20)
}

// otvoriDio otvara dio paketa za čitanje. Čitač vrati grešku čim dio
// prijeđe ostatak granice, pa se odrezan dio nikad ne čita kao cijeli.
func (g *granicaCopa) otvoriDio(f *zip.File) (io.ReadCloser, error) {
	if f.UncompressedSize64 > uint64(g.bajtova) {
		return nil, g.preveliko()
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	return &citacCopa{rc: rc, g: g}, nil
}

// citacCopa broji pročitane bajtove i oduzima ih od granice.
type citacCopa struct {
	rc io.ReadCloser
	g  *granicaCopa
}

// Read nikad ne traži više od jednog bajta preko ostatka: taj bajt kaže da
// je dio prevelik.
func (c *citacCopa) Read(p []byte) (int, error) {
	if int64(len(p)) > c.g.bajtova+1 {
		p = p[:c.g.bajtova+1]
	}
	n, err := c.rc.Read(p)
	if int64(n) > c.g.bajtova {
		c.g.bajtova = 0
		return 0, c.g.preveliko()
	}
	c.g.bajtova -= int64(n)
	return n, err
}

func (c *citacCopa) Close() error { return c.rc.Close() }

// potpisZaglavljaCopa počinje svako zaglavlje stavke u središnjem imeniku
// ZIP-a.
var potpisZaglavljaCopa = []byte("PK\x01\x02")

// velicinaCitanjaCopa je koliko se ZIP-a čita odjednom pri brojanju stavki.
const velicinaCitanjaCopa = 1 << 20

// provjeriBrojStavkiCopa javlja grešku kad ZIP može imati više od najvise
// stavki. Zove se prije zip.NewReader, koji za svaku stavku središnjeg
// imenika drži zapis u memoriji, a broj stavki s kraja imenika ga ne
// ograničava. Broji se svako mjesto s potpisom zaglavlja, pa je to gornja
// granica broja stavki.
func provjeriBrojStavkiCopa(r io.ReaderAt, size int64, najvise int) error {
	sr := io.NewSectionReader(r, 0, size)
	buf := make([]byte, velicinaCitanjaCopa)
	ostatak, n := 0, 0
	for {
		k, err := io.ReadFull(sr, buf[ostatak:])
		dio := buf[:ostatak+k]
		if n += bytes.Count(dio, potpisZaglavljaCopa); n > najvise {
			return fmt.Errorf("u arhivi je previše datoteka: smije ih imati najviše %d", najvise)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
		// zadnja tri bajta mogu biti početak potpisa koji se nastavlja dalje
		ostatak = copy(buf, dio[len(dio)-len(potpisZaglavljaCopa)+1:])
	}
}
