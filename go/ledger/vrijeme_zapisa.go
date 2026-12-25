package ledger

// Neki zapis u sadržaju nosi svoje vrijeme, a o njemu ovisi redoslijed: od
// više odluka o istom vrijedi ona s kasnijim vremenom. Isti sadržaj može
// prepisati i drugo računalo, u verziju sa svojom, ispravnom oznakom. Zato
// sama provjera oznake nije dovoljna.
//
// Verzija kojoj je vrijeme u sadržaju daleko ispred vremena u njezinoj oznaci
// neispravna je na svakom računalu i zauvijek (Neispravnost). Uspoređuju se
// samo ta dva vremena, a ne sat računala: kad bi verzija samo čekala svoje
// vrijeme, ušla bi poslije onoga što je u međuvremenu odlučeno, a na
// računalo kojem je granica već prešla preko nje ne bi stigla nikad.
//
// Koja vrsta zapisa nosi vrijeme i kako se čita, zna samo aplikacija.

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"
)

// VrijemeZapisa čita vrijeme koje verzija nosi u sadržaju; nulto kad ga nema
// ili se ne da pročitati. Dobije i sadržaj koji je napisao netko drugi, pa mora
// podnijeti svaki. Ishod smije ovisiti samo o verziji, ne i o satu ili bazi:
// inače dva računala ne bi odlučila isto.
type VrijemeZapisa func(Version) time.Time

// PostaviVrijemeZapisa zadaje vrstu zapisa koja u sadržaju nosi svoje vrijeme.
// Zove se pri pokretanju, prije prvog upisa i prve razmjene, i ista mora biti
// u svim izdanjima aplikacije koja za nju znaju. Nil je ukida.
func PostaviVrijemeZapisa(entity string, vrijeme VrijemeZapisa) {
	shemeMu.Lock()
	defer shemeMu.Unlock()
	if vrijeme == nil {
		delete(vremena, entity)
		return
	}
	vremena[entity] = vrijeme
}

// ZapisIspred javlja nosi li verzija u sadržaju vrijeme više od NajviseUnaprijed
// iza t. Vrsta bez zadanog vremena (PostaviVrijemeZapisa) ga ne nosi.
func ZapisIspred(v Version, t time.Time) bool {
	shemeMu.RLock()
	vrijeme := vremena[v.Entity]
	shemeMu.RUnlock()
	return vrijeme != nil && vrijeme(v).After(t.Add(NajviseUnaprijed))
}

// ispredOznake: vrijeme u sadržaju predaleko je ispred vremena u oznaci te
// verzije
func ispredOznake(v Version) bool {
	t, ok := VrijemeOznake(v.VersionID)
	return ok && ZapisIspred(v, t)
}

// entitetiSVremenom su vrste iz PostaviVrijemeZapisa, kao JSON za upit
func entitetiSVremenom() string {
	shemeMu.RLock()
	defer shemeMu.RUnlock()
	return jsonPopis(slices.Collect(maps.Keys(vremena)))
}

// jsonPopis je popis tekstova kao JSON, za json_each u upitu
func jsonPopis(popis []string) string {
	b, _ := json.Marshal(append([]string{}, popis...)) // popis tekstova uvijek je JSON
	return string(b)
}

// oznakeIspred su, kao JSON za upit, oznake verzija u knjizi koje su
// neispravne po vremenu u sadržaju. Mogle su ući prije nego što je knjiga to
// provjeravala. Upit ih sam ne prepozna, pa ih sažimanje i brisanje dobiju
// popisom. Bez vrsta s vremenom knjigu ne čita.
func (r *Recorder) oznakeIspred(ctx context.Context, db citac) (string, error) {
	oznake := []string{}
	if vrste := entitetiSVremenom(); vrste != "[]" {
		verzije, err := r.citajVerzije(ctx, db, `SELECT `+columns+` FROM record_versions
			WHERE entity IN (SELECT value FROM json_each(?))`, vrste)
		if err != nil {
			return "", fmt.Errorf("vrijeme u zapisima: %w", err)
		}
		for _, v := range verzije {
			if ispredOznake(v) {
				oznake = append(oznake, v.VersionID)
			}
		}
	}
	return jsonPopis(oznake), nil
}

// uvjetPrimanja je uvjetGranice bez verzija iz popisa ispred (oznakeIspred):
// verzije koje bi razmjena danas primila. Granica sadržaj ne gleda, a ovo je
// uvjet za ono što sažimanje i brisanje moraju ostaviti.
func uvjetPrimanja(sada time.Time, ispred string) (string, []any) {
	uvjet, args := uvjetGranice(sada)
	return uvjet + ` AND version_id NOT IN (SELECT value FROM json_each(?))`, append(args, ispred)
}
