package sync

// Kad zapis o drugom računalu, upisan pri uparivanju ili iz potvrde primanja,
// ide u knjigu, pa i na sva ostala računala. Potvrda može biti učitana tek
// nakon nekoliko dana, a računalo koje se uparuje može kasniti s razmjenom.
// Zapis upisan odmah bio bi najnoviji i svima bi vratio stare adrese. Zato
// ostane samo ovdje, za prvo spajanje. Kad razmjena s tim računalom prenese
// sve što ono ima, vrijedi zapis iz razmjene, a adresa i naziv iz uparivanja
// dopune njega. Zapis promijenjen nakon uparivanja ostaje kakav jest, a iz
// uparivanja dobije samo ono čega nema. Iz potvrde se zapis objavi samo ako ga
// nitko nema.

import (
	"cmp"
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/tkraljevic/syncnet/go/ledger"
)

// objaveNaCekanju su uparivanja nakon kojih s drugim računalom još nije
// razmijenjeno sve. Samo u memoriji: nakon ponovnog pokretanja objavi se
// zapis kojeg u knjizi nema, a adresu iz uparivanja pamti ovo računalo.
type objaveNaCekanju struct {
	mu   sync.Mutex
	ceka map[string]objavaNaCekanju
}

// objavaNaCekanju je izmjena zapisa nakon uparivanja (upareniCvor) i kad je
// upareno
type objavaNaCekanju struct {
	izmjena func(*Peer) (*Peer, error)
	upareno time.Time
}

func (o *objaveNaCekanju) zapamti(nodeID string, izmjena func(*Peer) (*Peer, error)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ceka == nil {
		o.ceka = map[string]objavaNaCekanju{}
	}
	o.ceka[nodeID] = objavaNaCekanju{izmjena: izmjena, upareno: time.Now()}
}

func (o *objaveNaCekanju) za(nodeID string) (objavaNaCekanju, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	c, ima := o.ceka[nodeID]
	return c, ima
}

func (o *objaveNaCekanju) zaboravi(nodeID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.ceka, nodeID)
}

// objaviNakonRazmjene upiše u knjigu ono što o drugom računalu zna samo ovo,
// kad je razmjena s njim uspjela i donijela sve zajedničke zapise. Kad upis ne
// uspije, uparivanje se pamti i pokušava se opet uz sljedeću razmjenu. Zove se
// pod bravom upisa (noteSync).
func (s *Service) objaviNakonRazmjene(ctx context.Context, peer *Peer, o syncOutcome) {
	if o.err != nil {
		return
	}
	p, err := s.zaObjavu(ctx, peer.NodeID)
	if err == nil && p != nil {
		if !s.primljenoZajednicko(ctx, peer, o) {
			return // ostatak donosi sljedeća razmjena
		}
		err = s.SavePeer(ctx, *p)
	}
	if !objavaSePonavlja(peer.NodeID, err) {
		s.objave.zaboravi(peer.NodeID)
	}
}

// objavaSePonavlja: objava nije uspjela, a može uspjeti uz sljedeću razmjenu.
// Zapis novijeg programa i ime koje je dobilo drugi ključ ovaj program ni tada
// ne smije prepisati. Grešku, osim prve od tih dviju, zapiše u dnevnik.
func objavaSePonavlja(nodeID string, err error) bool {
	if err == nil || errors.Is(err, ledger.ErrNovijaShema) {
		return false
	}
	log.Printf("razmjena: podaci o računalu %s ostali su samo na ovom računalu: %v", nodeID, err)
	return !errors.Is(err, ErrIstoImeDrugiKljuc)
}

// zaObjavu je zapis o računalu koji treba u knjigu: dopunjen iz uparivanja,
// ili kakav je ovdje, kad ga knjiga nema. nil kad nema što objaviti.
func (s *Service) zaObjavu(ctx context.Context, nodeID string) (*Peer, error) {
	zatecen, err := s.GetPeer(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if c, ima := s.objave.za(nodeID); ima {
		return s.dopunjen(ctx, nodeID, zatecen, c)
	}
	if zatecen == nil {
		return nil, nil
	}
	if ziv, err := zivUKnjizi(ctx, s.db, nodeID); ziv || err != nil {
		return nil, err
	}
	return zatecen, nil
}

// dopunjen je zapis o računalu dopunjen iz uparivanja c; nil kad ga je netko
// maknuo s popisa nakon uparivanja. Bilješke o razmjeni ostaju kakve jesu.
func (s *Service) dopunjen(ctx context.Context, nodeID string, zatecen *Peer, c objavaNaCekanju) (*Peer, error) {
	if zatecen == nil && s.maknutoSPopisa(ctx, nodeID, c.upareno) {
		return nil, nil
	}
	p, err := c.izmjena(zatecen)
	if err != nil || zatecen == nil {
		return p, err
	}
	p.LastSeen, p.LastSync, p.LastSyncNote = zatecen.LastSeen, zatecen.LastSync, zatecen.LastSyncNote
	if noviji, err := s.promijenjenOd(ctx, nodeID, c.upareno); err != nil || !noviji {
		return p, err
	}
	return samoPraznine(*p, *zatecen), nil
}

// promijenjenOd: zadnja verzija zapisa o računalu u knjizi nastala je u
// trenutku od ili poslije
func (s *Service) promijenjenOd(ctx context.Context, nodeID string, od time.Time) (bool, error) {
	zadnja, err := s.rec.Latest(ctx, EntityPeers, nodeID)
	if errors.Is(err, ledger.ErrNoVersion) {
		return false, nil
	}
	return err == nil && !zadnja.CreatedAt.Before(od), err
}

// samoPraznine je zapis p iz uparivanja uz zapis noviji od njega: naziv i
// adrese su iz novijeg, a iz p samo ono čega u njemu nema. nil kad novijem ne
// nedostaje ništa.
func samoPraznine(p, noviji Peer) *Peer {
	imao := len(noviji.Addresses) > 0
	if imao {
		p.Addresses = noviji.Addresses
	}
	p.Name = cmp.Or(noviji.Name, p.Name)
	if p.Name == noviji.Name && (imao || len(p.Addresses) == 0) {
		return nil
	}
	return &p
}

// primljenoZajednicko: nakon razmjene o u knjizi je sve iz zajedničkog kanala
// što je drugo računalo javilo da ima, osim onoga što ovo ne prima. Ono što se
// ovdje ne može upisati dok ne stigne nešto drugo (npr. članstvo autora) ne
// čeka se: kad razmjena više ne donosi ništa novo, prenijela je sve što može.
func (s *Service) primljenoZajednicko(ctx context.Context, peer *Peer, o syncOutcome) bool {
	if o.applied == 0 {
		return true
	}
	moja, err := s.rec.Frontier(ctx)
	_, odbijene := s.odbijeneOd(peer.PublicKey, s.ogradaSada(), s.sadOdbijenih())
	return err == nil && !josPrima(o.frontier, moja, odbijene.granica, func(kanal string) bool { return kanal == "" })
}
