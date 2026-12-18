package sync

import (
	"context"
	"database/sql"
)

// PriPrimanjuUMrezu je ono što aplikacija radi kad ovo računalo uđe u mrežu
// koja je postojala i prije: kad ga drugo računalo primi u mrežu ili kad
// osnuje mrežu s ključem zatečenim uz bazu. Zove se u istoj transakciji
// kao upis mreže, iza njega, s nazivom mreže. Ako vrati grešku, mreža se
// ne upiše. Vraćeni nastavak (smije biti nil) zove se tek kad je
// transakcija upisana.
type PriPrimanjuUMrezu func(ctx context.Context, tx *sql.Tx, mreza string) (nastavak func(), err error)

// PostaviPriPrimanjuUMrezu zadaje što se radi pri ulasku u mrežu koja je
// postojala i prije. Bez toga se uz upis mreže ne radi ništa.
func (s *Service) PostaviPriPrimanjuUMrezu(f PriPrimanjuUMrezu) { s.priPrimanju.Store(&f) }

// priPrimanjuUMrezu zove ono što je zadano s PostaviPriPrimanjuUMrezu
func (s *Service) priPrimanjuUMrezu(ctx context.Context, tx *sql.Tx, mreza string) (func(), error) {
	f := s.priPrimanju.Load()
	if f == nil || *f == nil {
		return nil, nil
	}
	return (*f)(ctx, tx, mreza)
}
