package ledger

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Zadani zapisi su popisi koje nosi sam program. Svako računalo upiše ih pri
// prvom pokretanju, prije nego što uđe u mrežu, pa ih u mreži upiše svako
// novo. Oznake zapisa svuda su iste. Da novo računalo ne vrati na zadano ono
// što je u mreži netko promijenio, ugasio ili obrisao, verzija zadanog zapisa
// u oznaci ne nosi današnje vrijeme nego davno: u poretku je ispred svake
// izmjene i svakog brisanja.

// ErrKrajZadanih znači da granični dan zadanih zapisa nije zadan ili nije iza
// 1. 1. 1970.
var ErrKrajZadanih = errors.New("za zadane zapise treba granični dan iza 1. 1. 1970.")

// vrijemeZadanog je vrijeme zadane verzije upisane u trenutku sada: onoliko
// prije kraja koliko je sada poslije njega. Što je upis kasniji, vrijeme je
// ranije, pa od dva zadana zapisa ostaje onaj koji je upisan prije. Popis se s
// izdanjem programa smije promijeniti, a novo računalo ne mijenja ni zadano
// koje mreža već ima. Sat koji pokazuje vrijeme prije kraja ne daje vrijeme
// iza njega. Milisekunda manje je zbog oznakaVerzije, koja ide iza zadane.
func vrijemeZadanog(sada, kraj time.Time) time.Time {
	return kraj.Add(-max(sada.Sub(kraj), 0) - time.Millisecond)
}

// RecordZadano upisuje zadani zapis u zajednički kanal i javlja je li ga
// upisao. Zapis koji knjiga već ima, i obrisan, ne upisuje: tada vrijedi ono
// što je u knjizi, pa ga pozivatelj ne stavlja ni na površinu.
//
// Dan kraj zadaje aplikacija: raniji od svega što je njome ikad upisano i isti
// u svim njezinim izdanjima. Poredak zadanih po vremenu upisa vrijedi dok od
// kraja ne prođe onoliko koliko je od 1970. do njega; zadani upisani poslije
// toga i dalje su ispred svake izmjene, ali među sobom nemaju stalan red.
//
// Samo za prvo pokretanje, dok s ovog računala još ništa nije otišlo. Druga
// računala poslije traže samo verzije iza zadnje koju od njega imaju
// (Frontier), a ova je ispred, pa do njih više ne bi stigla. Zapis koji nosi
// svoje, današnje vrijeme (PostaviVrijemeZapisa) ne može biti zadan: daleko je
// ispred oznake, pa ga knjiga odbije.
func (r *Recorder) RecordZadano(ctx context.Context, tx Execer, entity, entityID string, payload any, kraj time.Time) (bool, error) {
	if kraj.UnixMilli() <= 0 || !IspravnoVrijeme(kraj) {
		return false, fmt.Errorf("zadani zapis %s/%s: %w", entity, entityID, ErrKrajZadanih)
	}
	var ima bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM record_versions WHERE entity = ? AND entity_id = ?)`,
		entity, entityID).Scan(&ima); err != nil {
		return false, fmt.Errorf("zadani zapis %s/%s: %w", entity, entityID, err)
	}
	if ima {
		return false, nil
	}
	_, err := r.write(ctx, tx, "", entity, entityID, payload, false, oznakaZa(vrijemeZadanog(Sada(), kraj)))
	return err == nil, err
}
