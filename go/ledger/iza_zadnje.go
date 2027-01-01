package ledger

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Satovi računala nisu isti, pa u knjizi smije stajati verzija s oznakom
// malo ispred ovog sata. Verzija koja je mijenja, ili dolazi iza nje u istom
// kanalu, mora imati veću oznaku: poredak oznaka odlučuje koja je verzija
// zapisa zadnja i što druga strana još nema.

// NajviseIzaPrethodne je koliko prethodna verzija zapisa smije biti ispred
// sata, a da nova ipak stane iza nje. Pokriva krivu vremensku zonu. Iza
// verzije iz daljeg vremena nova dobije današnju oznaku: inače je druga
// računala ne bi primila dok to vrijeme ne dođe.
const NajviseIzaPrethodne = 24 * time.Hour

const (
	// najviseIzaVlastite je isto za zadnju vlastitu verziju u kanalu. Drugo
	// računalo primi oznaku do NajviseUnaprijed ispred svog sata, a taj sat
	// smije ići naprijed još toliko.
	najviseIzaVlastite = 2 * NajviseUnaprijed

	// razmakOdPrethodne je koliko nova stoji iza verzije istog zapisa. Drugo
	// računalo smije isto brisanje ponoviti milisekundu iza njega
	// (ArchiveNakon), a zapis koji je ovdje vraćen mora ostati i iza toga.
	razmakOdPrethodne = 2 * time.Millisecond
)

// StaneIza javlja da nova verzija istog zapisa upisana sada dolazi iza ove
// oznake. Iza verzije iz daljeg vremena ne dolazi, pa ponovljen upis takvog
// zapisa ne bi ništa promijenio.
func StaneIza(oznaka string) bool {
	t, ok := VrijemeOznake(oznaka)
	return ok && !t.After(Sada().Add(NajviseIzaPrethodne))
}

// novaOznaka je oznaka nove vlastite verzije zapisa u kanalu
// (oznakaVerzije). Bez zadane verzije nakon stoji i iza prethodnih verzija
// zapisa i zadnje vlastite u kanalu (izaZadnjih).
func (r *Recorder) novaOznaka(ctx context.Context, tx Execer, kanal, entity, entityID, nakon string) (string, error) {
	id, err := oznakaVerzije(nakon)
	if err != nil || nakon != "" {
		return id, err
	}
	return r.izaZadnjih(ctx, tx, id, kanal, entity, entityID)
}

// izaZadnjih je oznaka id, a kad nije veća od najveće vlastite verzije u
// kanalu ili najveće verzije istog zapisa, veća od ovih dviju: prva iza
// vlastite i ona razmakOdPrethodne iza verzije zapisa. Verzija dalje ispred
// sata od NajviseIzaPrethodne, odnosno najviseIzaVlastite, ne broji se, ali
// se broji ona ispod nje: računala koja dalju nemaju vide baš tu. Čita se
// kroz tx, da se vide i verzije koje je ista transakcija već upisala.
// Granice idu po satu Sada, kao i ono što se šalje drugima. Pomaknuta
// oznaka ne ulazi u Sada: granica za primljene verzije inače bi se pomicala
// za tuđim satom.
func (r *Recorder) izaZadnjih(ctx context.Context, tx Execer, id, kanal, entity, entityID string) (string, error) {
	sada := Sada()
	vlastita, err := najvecaDo(ctx, tx, "node_id = ? AND channel = ?", r.nodeID, kanal, sada.Add(najviseIzaVlastite))
	if err != nil {
		return "", err
	}
	prethodna, err := najvecaDo(ctx, tx, "entity = ? AND entity_id = ?", entity, entityID, sada.Add(NajviseIzaPrethodne))
	if err != nil {
		return "", err
	}
	nova, izaVlastite, izaPrethodne := uuid.MustParse(id), "", ""
	if id <= vlastita {
		izaVlastite = prvaIza(nova, uuid.MustParse(vlastita)).String()
	}
	if id <= prethodna {
		izaPrethodne = saVremenom(nova, msOznake(uuid.MustParse(prethodna))+uint64(razmakOdPrethodne.Milliseconds())).String()
	}
	return max(id, izaVlastite, izaPrethodne), nil
}

// najvecaDo je najveća ispravna oznaka s vremenom do t među verzijama koje
// ispunjavaju uvjet s dva argumenta, ili prazno. Oba uvjeta iz izaZadnjih
// imaju svoj indeks koji završava oznakom.
func najvecaDo(ctx context.Context, tx Execer, uvjet, a, b string, t time.Time) (string, error) {
	var oznaka string
	err := tx.QueryRowContext(ctx, `
		SELECT version_id FROM record_versions
		WHERE `+uvjet+` AND version_id <= ? AND version_id GLOB ? AND NOT `+izvanGodina+`
		ORDER BY version_id DESC LIMIT 1
	`, a, b, oznakaZa(t), globOznake).Scan(&oznaka)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("greška pri traženju verzije ispred nove: %w", err)
	}
	return oznaka, nil
}

// prvaIza je oznaka id s vremenom i rednim brojem prvim iza oznake prije.
// Redni broj je 12 bita iza vremena; kad se potroši, vrijeme ide za
// milisekundu dalje. Slučajni dio ostaje od id, pa dva računala iza iste
// verzije ne dobiju istu oznaku.
func prvaIza(id, prije uuid.UUID) uuid.UUID {
	redni := msOznake(prije)<<12 | uint64(prije[6]&0x0f)<<8 | uint64(prije[7])
	redni++
	id = saVremenom(id, redni>>12)
	id[6], id[7] = 0x70|byte(redni>>8&0x0f), byte(redni)
	return id
}

// saVremenom je oznaka id s vremenom ms
func saVremenom(id uuid.UUID, ms uint64) uuid.UUID {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], ms)
	copy(id[:6], b[2:])
	return id
}
