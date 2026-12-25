package ledger

// O nekom zapisu ne odlučuje uvijek zadnja verzija: aplikacija može imati
// pravilo po kojem zadnja ne vrijedi. Nova se verzija tada mora nastaviti na
// onu koja vrijedi. Inače bi iz one koja ne vrijedi prenijela polja koja ovaj
// program ne poznaje, a njezina novija shema zabranila bi izmjenu.

import "context"

// Prethodna od verzija zapisa, od najnovije prema najstarijoj, bira onu na
// koju se nastavlja nova. Vraća jednu od primljenih; prazna znači da izbora
// nema, pa je prethodna zadnja.
type Prethodna func([]Version) Version

// PostaviPrethodnu zadaje izbor prethodne verzije za vrstu zapisa. Na
// izabranu nova pokazuje (Supersedes), iz nje se prenose nepoznata polja i
// njezina se shema gleda. Oznaka nove i dalje dolazi iza svih verzija zapisa.
// Sažimanje za izbor ne zna: verziju koja mu treba čuva pravilo ZadrziPo. Zove
// se pri pokretanju, prije prvog upisa. Nil ga ukida.
func PostaviPrethodnu(entity string, izbor Prethodna) {
	shemeMu.Lock()
	defer shemeMu.Unlock()
	if izbor == nil {
		delete(prethodne, entity)
		return
	}
	prethodne[entity] = izbor
}

// prethodnaVerzija je zadnja verzija zapisa, bilo čijeg čvora, a uz
// PostaviPrethodnu ona koju pravilo izabere. Prazna je kad zapisa u knjizi
// nema. Verzija čije se vrijeme nastanka ne da pročitati ne broji se
// (UvjetVremena).
func (r *Recorder) prethodnaVerzija(ctx context.Context, tx Execer, entity, entityID string) (Version, error) {
	shemeMu.RLock()
	izbor := prethodne[entity]
	shemeMu.RUnlock()
	granica := ""
	if izbor == nil {
		granica = " LIMIT 1"
	}
	verzije, err := r.citajVerzije(ctx, tx, `SELECT `+columns+` FROM record_versions
		WHERE entity = ? AND entity_id = ? AND NOT `+izvanGodina+` ORDER BY version_id DESC`+granica, entity, entityID)
	if err != nil || len(verzije) == 0 {
		return Version{}, err
	}
	if izbor != nil {
		if v := izbor(verzije); v.VersionID != "" {
			return v, nil
		}
	}
	return verzije[0], nil
}
