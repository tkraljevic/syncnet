package sync

// Opoziv i članstvo vrijede sami za sebe: potpisao ih je ključ mreže ili
// primatelj s ovlašću, a ne samo autor verzije koja ih nosi. Zato vrijede
// čim stignu, i kad verzija u kojoj su stigli ne može u knjigu: autor joj
// još nije poznat, ili pod njezinom oznakom već stoji drugi zapis. Takav
// opoziv ili članstvo ovo računalo upiše kao svoju verziju, pa ide i dalje.
// Zapis koji je u knjizi ne mijenja se.

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"slices"
	"time"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// potvrdePoruke su opozivi, članstva i ovlasti iz verzija poruke. Potpis im
// ovdje nije provjeren.
type potvrdePoruke struct {
	opozivi  []Opoziv
	clanstva []syncnet.Membership
	ovlasti  []syncnet.Ovlast
	// samostalni su zapisi entiteta koje je prijavila aplikacija
	// (samostalni_zapisi.go)
	samostalni []ledger.Version
}

// procitajPotvrde čita potvrde iz verzija pod čijom su oznakom zapisa.
// Opoziv vrijedi i iz arhivirane verzije, a članstvo i ovlast ne.
func procitajPotvrde(verzije []ledger.Version) (p potvrdePoruke) {
	for _, v := range verzije {
		switch {
		case v.Entity == EntityOpozivi:
			p.opozivi = dodajPodOznakom(p.opozivi, v, func(op Opoziv) string { return op.ID })
		case v.Archived:
		case v.Entity == EntityMemberships:
			p.clanstva = dodajPodOznakom(p.clanstva, v, func(m syncnet.Membership) string { return m.DeviceID })
		case v.Entity == EntityOvlasti:
			p.ovlasti = dodajPodOznakom(p.ovlasti, v, func(o syncnet.Ovlast) string { return o.DeviceID })
		}
	}
	return p
}

// dodajPodOznakom doda u popis potvrdu iz verzije v kad joj je oznaka jednaka
// oznaci zapisa
func dodajPodOznakom[T any](popis []T, v ledger.Version, oznaka func(T) string) []T {
	var x T
	if json.Unmarshal(v.Payload, &x) != nil || oznaka(x) != v.EntityID {
		return popis
	}
	return append(popis, x)
}

// upisiPotvrdeIzPoruke upiše valjane opozive, članstva i samostalne zapise
// aplikacije iz stiglo kojih nema u knjizi, a neće ih donijeti ni upis
// verzija koje slijede (upis). Gleda se samo zajednički kanal: iz drugoga
// potvrda ne ide računalu koje ga ne prati.
// Zove se prije tog upisa, s onim što je stiglo i prije ijedne provjere
// verzija: kad ne uspije, granica knjige još nije prešla preko njih, pa će
// stići opet. Bravu uzima (uzmi) samo kad ima što upisati.
func (s *Service) upisiPotvrdeIzPoruke(ctx context.Context, stiglo, upis []ledger.Version, uzmi func(context.Context) error) error {
	p := procitajPotvrde(stiglo)
	p.samostalni = s.samostalneMedju(stiglo)
	if p.prazno() {
		return nil
	}
	if fali, err := s.potvrdeKojihNema(ctx, p, upis); err != nil || fali.prazno() {
		return err
	}
	if err := uzmi(ctx); err != nil {
		return err
	}
	defer s.pustiBravu()
	fali, err := s.potvrdeKojihNema(ctx, p, upis) // dok se čekala brava, mogle su stići drugim putem
	if err != nil || fali.prazno() {
		return err
	}
	return s.upisiKojihNema(ctx, fali)
}

// upisiKojihNema upiše potvrde i samostalne zapise fali kao verzije ovog
// računala, sve ili ništa. Bravu upisa drži pozivatelj.
func (s *Service) upisiKojihNema(ctx context.Context, fali potvrdePoruke) error {
	var oznake []string
	if err := s.uTransakciji(ctx, func(tx *sql.Tx) (err error) {
		if err = s.upisiPotvrde(ctx, tx, fali); err == nil {
			oznake, err = s.upisiSamostalne(ctx, tx, fali.samostalni)
		}
		return err
	}); err != nil {
		return err
	}
	s.samostalneNaPovrsinu(ctx, oznake)
	if len(fali.opozivi)+len(fali.clanstva) == 0 {
		return nil
	}
	log.Printf("razmjena: %d opoziva i %d članstava stiglo je u verzijama koje ne ulaze u knjigu, pa ih je ovo računalo upisalo kao svoje", len(fali.opozivi), len(fali.clanstva))
	s.javiPromjenuClanstva()
	return nil
}

func (p potvrdePoruke) prazno() bool {
	return len(p.opozivi)+len(p.clanstva)+len(p.samostalni) == 0
}

// potvrdeKojihNema su valjani opozivi, članstva i samostalni zapisi iz p
// kojih nema u knjizi ni među verzijama koje upis u nju donosi. Izvan mreže
// nema nijednog opoziva ni članstva.
func (s *Service) potvrdeKojihNema(ctx context.Context, p potvrdePoruke, upis []ledger.Version) (fali potvrdePoruke, err error) {
	nove, err := s.nezauzete(ctx, upis)
	if err != nil {
		return fali, err
	}
	if fali.samostalni, err = s.samostalniKojihNema(ctx, p.samostalni, nove); err != nil || len(p.opozivi)+len(p.clanstva) == 0 {
		return fali, err
	}
	poznata, err := s.ucitajClanstva(ctx)
	if errors.Is(err, errNijeClan) {
		return fali, nil
	}
	if err != nil {
		return fali, err
	}
	dolazi := procitajPotvrde(nove)
	if fali.opozivi, err = s.opoziviKojihNema(ctx, poznata, p, dolazi.opozivi); err != nil {
		return fali, err
	}
	fali.clanstva, err = s.clanstvaKojihNema(ctx, poznata.mreza, p.clanstva, dolazi.clanstva)
	return fali, err
}

// nezauzete su verzije iz zajedničkog kanala čija je oznaka u knjizi
// slobodna, svaka oznaka jednom: samo njih upis stvarno zapiše. Gleda samo
// verzije s potvrdama.
func (s *Service) nezauzete(ctx context.Context, verzije []ledger.Version) ([]ledger.Version, error) {
	var out []ledger.Version
	vidjeno := map[string]bool{}
	for _, v := range verzije {
		bilo := vidjeno[v.VersionID]
		vidjeno[v.VersionID] = true
		if bilo || v.Channel != "" || !s.nosiPotvrdu(v) {
			continue
		}
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM record_versions WHERE version_id = ?`, v.VersionID).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			out = append(out, v)
		}
	}
	return out, nil
}

// nosiPotvrdu: verzija je opoziv, članstvo ili samostalan zapis aplikacije
func (s *Service) nosiPotvrdu(v ledger.Version) bool {
	return v.Entity == EntityOpozivi || v.Entity == EntityMemberships || s.samostalni[v.Entity] != nil
}

// opoziviKojihNema su opozivi iz p koji vrijede (opozivVrijedi), a nisu ni
// među onima koji dolaze upisom ni u knjizi, u verziji koja ide svima
// (zajednički kanal i ledger.UvjetVremena). Isti opoziv je onaj s istom oznakom (sadrži sažetak
// potpisa), pa svaki ide najviše jednom.
func (s *Service) opoziviKojihNema(ctx context.Context, poznata *poznataClanstva, p potvrdePoruke, dolaze []Opoziv) ([]Opoziv, error) {
	var out []Opoziv
	primatelji, err := s.primateljiZaOpoziv(ctx, poznata, p)
	if err != nil {
		return nil, err
	}
	gledan := oznakeIspravnih(dolaze)
	for _, op := range p.opozivi {
		if gledan[op.ID] || !opozivVrijedi(op, poznata.mreza, primatelji) {
			continue
		}
		gledan[op.ID] = true
		uKnjizi, err := s.opozivUKnjizi(ctx, op.ID, "channel = '' AND "+ledger.UvjetVremena("created_at"))
		if err != nil {
			return nil, err
		}
		if !uKnjizi {
			out = append(out, op)
		}
	}
	return out, nil
}

// oznakeIspravnih su oznake opoziva koji su ispravni
func oznakeIspravnih(opozivi []Opoziv) map[string]bool {
	out := map[string]bool{}
	for _, op := range opozivi {
		if op.Ispravan() {
			out[op.ID] = true
		}
	}
	return out
}

// opozivVrijedi: opoziv je ispravan, s vremenima koja se mogu upisati, a
// potpisao ga je ključ mreže ili, kad je opoziv članstva, računalo s ovlašću
// za primanje (primatelji)
func opozivVrijedi(op Opoziv, mreza ed25519.PublicKey, primatelji map[string]bool) bool {
	return vremenaOpoziva(op) && op.Ispravan() && (op.Potpisao(mreza) || op.Vrsta == OpozivClanstva && primatelji[op.Potpisnik])
}

// primateljiZaOpoziv su ključevi računala s ovlašću koja vrijedi
// (ovlastVrijedi): iz knjige i tablice, iz poznatih članstava koja su oni
// izdali i iz same poruke
func (s *Service) primateljiZaOpoziv(ctx context.Context, poznata *poznataClanstva, p potvrdePoruke) (map[string]bool, error) {
	potpisnici := map[string]bool{}
	for _, op := range p.opozivi {
		potpisnici[op.Potpisnik] = true
	}
	trazen := func(o syncnet.Ovlast) bool { return potpisnici[o.DeviceKey] }
	ovlasti, err := s.vazeceOvlasti(ctx, trazen)
	if err != nil {
		return nil, err
	}
	iz := p.ovlasti
	for _, clanstva := range [][]syncnet.Membership{poznata.sva, p.clanstva} {
		for _, m := range clanstva {
			if m.Primatelj != nil {
				iz = append(iz, *m.Primatelj)
			}
		}
	}
	out := map[string]bool{}
	for _, o := range append(ovlasti, s.valjaneOvlasti(ctx, poznata.mreza, iz, trazen)...) {
		out[o.DeviceKey] = true
	}
	return out, nil
}

// clanstvaKojihNema su članstva iz poruke koja sada vrijede, a knjiga
// (clanstvaKojaIdu) ni upis (dolaze) nemaju ni njega, ni isto tako ili kasnije izdano istog
// računala i ključa koje još vrijedi. Od više takvih u poruci uzima se
// zadnje izdano. Prijepisi istog članstva gledaju se jednom, i u poruci i u
// knjizi.
func (s *Service) clanstvaKojihNema(ctx context.Context, mreza ed25519.PublicKey, izPoruke, dolaze []syncnet.Membership) ([]syncnet.Membership, error) {
	uKnjizi, err := s.clanstvaKojaIdu(ctx)
	if err != nil {
		return nil, err
	}
	knjiga := &poznataClanstva{s: s, mreza: mreza, sva: append(uKnjizi, dolaze...)}
	zadnja := knjiga.zadnjaNova(ctx, izPoruke)
	knjiga.izostaviStarija(ctx, zadnja)
	var out []syncnet.Membership
	for _, k := range slices.Sorted(maps.Keys(zadnja)) {
		out = append(out, zadnja[k])
	}
	return out, nil
}

// zadnjaNova su, po računalu i ključu, zadnje izdana članstva iz poruke koja
// sada vrijede, a među poznatima ih nema
func (p *poznataClanstva) zadnjaNova(ctx context.Context, izPoruke []syncnet.Membership) map[string]syncnet.Membership {
	poznato := sadrzajiClanstava(p.sva)
	zadnja := map[string]syncnet.Membership{}
	for _, m := range izPoruke {
		if !vremenaClanstva(m) || rokPrijeIzdavanja(m) {
			continue
		}
		m = uIzdanomObliku(m)
		k := kljucSadrzaja(m)
		if poznato[k] {
			continue
		}
		poznato[k] = true
		if z, ima := zadnja[racunaloIKljuc(m)]; ima && !z.IssuedAt.Before(m.IssuedAt) || !p.vrijedi(ctx, m) {
			continue
		}
		zadnja[racunaloIKljuc(m)] = m
	}
	return zadnja
}

// sadrzajiClanstava su sadržaji članstava (kljucSadrzaja) s vremenima u UTC-u
func sadrzajiClanstava(clanstva []syncnet.Membership) map[string]bool {
	out := map[string]bool{}
	for _, m := range clanstva {
		out[kljucSadrzaja(uUTC(m))] = true
	}
	return out
}

// izostaviStarija iz zadnja (po računalu i ključu) makne svako za koje je
// poznato isto tako ili kasnije izdano članstvo koje sada vrijedi
func (p *poznataClanstva) izostaviStarija(ctx context.Context, zadnja map[string]syncnet.Membership) {
	vidjeno := map[string]bool{}
	for _, x := range p.sva {
		k := racunaloIKljuc(x)
		m, trazi := zadnja[k]
		if !trazi || x.IssuedAt.Before(m.IssuedAt) || !vremenaClanstva(x) {
			continue
		}
		sadrzaj := kljucSadrzaja(uUTC(x))
		if vidjeno[sadrzaj] {
			continue
		}
		vidjeno[sadrzaj] = true
		if p.vrijedi(ctx, x) {
			delete(zadnja, k)
		}
	}
}

func racunaloIKljuc(m syncnet.Membership) string { return m.DeviceID + "\x00" + m.DeviceKey }

// uUTC je isto članstvo s vremenima u UTC-u
func uUTC(m syncnet.Membership) syncnet.Membership {
	m.IssuedAt, m.ExpiresAt = m.IssuedAt.UTC(), m.ExpiresAt.UTC()
	if m.Primatelj != nil {
		o := m.Primatelj.UTC()
		m.Primatelj = &o
	}
	return m
}

// uIzdanomObliku je članstvo onako kako ga piše onaj tko ga izdaje: vremena
// u UTC-u i na sekundu, a vlastiti potpis u uobičajenom base64. Zapis
// potpisa ovlasti ostaje kakav jest, jer ga potpis članstva pokriva.
func uIzdanomObliku(m syncnet.Membership) syncnet.Membership {
	m = uUTC(m)
	m.IssuedAt, m.ExpiresAt = m.IssuedAt.Truncate(time.Second), m.ExpiresAt.Truncate(time.Second)
	m.Signature = potpisUBase64(m.Signature)
	if o := m.Primatelj; o != nil {
		o.IssuedAt, o.ExpiresAt = o.IssuedAt.Truncate(time.Second), o.ExpiresAt.Truncate(time.Second)
	}
	return m
}

func potpisUBase64(potpis string) string {
	b, err := base64.StdEncoding.DecodeString(potpis)
	if err != nil {
		return potpis
	}
	return base64.StdEncoding.EncodeToString(b)
}

// rokPrijeIzdavanja: članstvo je isteklo i prije nego što je izdano, pa
// potpis u trenutku izdavanja ne vrijedi. Bez roka (prazno) ne istječe.
func rokPrijeIzdavanja(m syncnet.Membership) bool {
	return !m.ExpiresAt.IsZero() && m.ExpiresAt.Before(m.IssuedAt)
}

// upisiPotvrde upiše opozive i članstva u tablice i u knjigu, kao verzije
// ovog računala. Redak članstva mijenja samo kasnije izdano
// (redakJeNoviji), a u knjigu ide svako, i iza zapisa novije sheme pod istom
// oznakom (ledger.RecordPotpisan).
func (s *Service) upisiPotvrde(ctx context.Context, tx *sql.Tx, p potvrdePoruke) error {
	for _, op := range p.opozivi {
		if err := s.upisiOpoziv(ctx, tx, op); err != nil {
			return err
		}
	}
	for _, m := range p.clanstva {
		if err := s.upisiPrimljenoClanstvo(ctx, tx, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) upisiPrimljenoClanstvo(ctx context.Context, tx *sql.Tx, m syncnet.Membership) error {
	redak, err := scanMembership(tx.QueryRowContext(ctx, `SELECT `+stupciClanstva+` FROM memberships WHERE node_id = ?`, m.DeviceID))
	if err == nil && s.redakJeNoviji(redak, m) {
		_, err = s.rec.RecordPotpisan(ctx, tx, EntityMemberships, m.DeviceID, m)
		return err
	}
	return s.upisiClanstvo(ctx, tx, m) // bez retka, ili s retkom koji se ne da pročitati
}

// redakJeNoviji: redak tablice je članstvo valjanog potpisa koje nije
// izdano prije m. Redak bez valjanog potpisa ne gleda se.
func (s *Service) redakJeNoviji(redak, m syncnet.Membership) bool {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	pub, err := syncnet.ParsePublicKey(redak.DeviceKey)
	return err == nil && network != nil && redak.Verify(network.Public, pub, redak.IssuedAt) == nil && !redak.IssuedAt.Before(m.IssuedAt)
}
