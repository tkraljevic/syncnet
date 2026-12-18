package sync

// Uparivanje poništava odgodu razmjene. Čvor koji redom ne odgovara
// automatska razmjena zove sve rjeđe, do osam razmaka (due u status.go).
// Uspješno uparivanje dokazuje da je drugi čvor tu, često na adresi koju
// ovaj dotad nije znao. Primjer: laptop od kuće mnogo puta zaredom zove
// uredsku adresu koja se izvana ne vidi; zatim se laptop i ured upare
// preko Tailscalea, a automatska razmjena ured ne bi zvala još dugo. Sad uparivanje briše niz neuspjeha za taj čvor, pa
// ga zove već sljedeći krug, a dok automatska razmjena radi, razmjena s
// njim kreće odmah, u pozadini.
//
// Uparivanje potvrđuju oba čvora, a odmah razmjenjuje samo onaj koji je
// nazvao: razgovor ide u oba smjera, pa bi drugi s druge strane samo još
// jednom poslao iste verzije, a svjež čvor dvaput primao cijeli početni
// paket. Pozivatelj je upravo dokazao da drugi čvor može nazvati; onaj
// koji je čekao poziv možda njega ne može (laptop iza kućnog usmjerivača).
//
// Niz neuspjeha drugih čvorova ostaje, a obična neuspjela razmjena broji
// se kao i prije (recordSyncState). Stanje razmjene je lokalno
// (peer_sync), pa u knjigu ne ide ništa.

import (
	"context"
	"log"
)

// nakonUparivanja: uparivanje s čvorom je uspjelo. Odgoda zbog prijašnjih
// neuspjeha za njega više ne vrijedi, a kad je ovaj čvor nazvao, drugi je
// član mreže i automatska razmjena radi, razmjena s njim kreće odmah.
func (s *Service) nakonUparivanja(ctx context.Context, nodeID string, clan, pozvao bool) {
	s.ponistiOdgodu(ctx, nodeID)
	auto := s.kontekstAutomatske()
	if !clan || !pozvao || auto == nil {
		return
	}
	s.nakonUparenja.Go(func() {
		s.zapisiIshode(PovodUparivanje, s.syncPeers(auto, []Peer{{NodeID: nodeID}}))
	})
}

// ponistiOdgodu briše niz neuspjelih razmjena s čvorom, pa ga automatska
// razmjena zove već sljedećim krugom. Piše pod bravom upisa, kao i
// bilješka o razmjeni (zabiljezi).
func (s *Service) ponistiOdgodu(ctx context.Context, nodeID string) {
	if err := s.uzmiBravu(ctx); err != nil {
		log.Printf("razmjena: odgoda za čvor %s nije poništena: %v", nodeID, err)
		return
	}
	defer s.pustiBravu()
	if _, err := s.db.ExecContext(ctx, `UPDATE peer_sync SET fails = 0 WHERE node_id = ?`, nodeID); err != nil {
		log.Printf("razmjena: odgoda za čvor %s nije poništena: %v", nodeID, err)
	}
}

// kontekstAutomatske je kontekst automatske sinkronizacije; nil dok nije
// uključena
func (s *Service) kontekstAutomatske() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.autoCtx
}
