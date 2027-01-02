package sync

// Koje članstvo vrijedi za oznaku računala.
//
// Red u tablici članstava kaže samo što je zadnje stiglo pod tom oznakom:
// prepisuje ga svaka primljena verzija, i krivotvorena, a briše ga svaka
// arhivirana verzija, koju može poslati bilo koji član. Potpis se pri
// primjeni ne provjerava (apply_mreza.go). Zato se ključ računala ne uzima
// iz tog reda, nego iz svih članstava koja ovaj čvor zna (red u tablici i
// sve verzije u knjizi, i arhivirane), i to samo iz onih koja vrijede:
// potpis do ključa mreže, rok i opoziv (provjeriClanstvo). Članstvo tako
// ukida samo potpisan opoziv.
//
// Kad za istu oznaku vrijede dva članstva s različitim ključem, čije je ime
// kaže ime_i_kljuc.go: prednost ima ključ koji je potvrdio ključ mreže, a
// inače onaj iz prvog izdanog članstva. Sukob ide u dnevnik. Takvo članstvo
// može potpisati samo ključ mreže ili ovlašteni primatelj, npr. primatelj
// koji za računalo tog imena još ne zna. Novi ključ istog računala zato
// vrijedi tek kad staro članstvo više ne vrijedi: uz opoziv (zaborav, opoziv
// i ponovno primanje, kao i dosad) ili istek.

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"slices"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// errNijeClan: računalo nema valjano članstvo u našoj mreži (ili ovaj čvor
// nije ni u jednoj mreži)
var errNijeClan = errors.New("nije član naše mreže")

// poznataClanstva su sva članstva koja ovaj čvor zna, najranije izdana
// prva, i ključ mreže kojim se provjeravaju
type poznataClanstva struct {
	s     *Service
	mreza ed25519.PublicKey
	sva   []syncnet.Membership
}

// ucitajClanstva čita sva članstva koja ovaj čvor zna: redove tablice i
// članstva iz svih verzija u knjizi. Kad ovaj čvor nije ni u jednoj mreži,
// errNijeClan.
func (s *Service) ucitajClanstva(ctx context.Context) (*poznataClanstva, error) {
	s.mu.Lock()
	network := s.network
	s.mu.Unlock()
	if network == nil {
		return nil, errNijeClan
	}
	sva, err := s.clanstvaUKnjizi(ctx)
	if err != nil {
		return nil, err
	}
	uTablici, err := s.svaClanstva(ctx)
	if err != nil {
		return nil, err
	}
	// Izdana u istoj sekundi idu redom kojim su upisana u knjigu (oznaka
	// verzije je ista na svim čvorovima), a red tablice iza njih: on je ono
	// što je zadnje stiglo.
	return &poznataClanstva{s: s, mreza: network.Public, sva: redomIzdavanja(append(sva, uTablici...))}, nil
}

// clanstvaUKnjizi su članstva iz svih verzija u knjizi, redom nastanka.
// Verzija koja se ne da pročitati kao članstvo se preskače: poslati je
// može bilo koji član.
func (s *Service) clanstvaUKnjizi(ctx context.Context) ([]syncnet.Membership, error) {
	return sadrzajiVerzija[syncnet.Membership](ctx, s.db, `SELECT payload FROM record_versions WHERE entity = ? ORDER BY version_id`, EntityMemberships)
}

// clanstvaKojaIdu su članstva iz verzija u knjizi koje razmjena daje svima,
// dakle iz zajedničkog kanala i bez onih s nečitljivim vremenom nastanka
func (s *Service) clanstvaKojaIdu(ctx context.Context) ([]syncnet.Membership, error) {
	return sadrzajiVerzija[syncnet.Membership](ctx, s.db, `SELECT payload FROM record_versions WHERE entity = ? AND channel = '' AND `+
		ledger.UvjetVremena("created_at")+` ORDER BY version_id`, EntityMemberships)
}

// sadrzajiVerzija su sadržaji verzija iz upita koji vraća samo payload,
// redom upita. Sadržaj koji se ne da pročitati kao T se preskače: poslati
// ga može bilo koji član.
func sadrzajiVerzija[T any](ctx context.Context, db *sql.DB, upit string, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, upit, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var x T
		if json.Unmarshal([]byte(payload), &x) == nil {
			out = append(out, x)
		}
	}
	return out, rows.Err()
}

// vrijedi: potpis do ključa mreže, rok i opoziv
func (p *poznataClanstva) vrijedi(ctx context.Context, m syncnet.Membership) bool {
	pub, err := syncnet.ParsePublicKey(m.DeviceKey)
	return err == nil && p.s.provjeriClanstvo(ctx, p.mreza, m, pub) == nil
}

// izabrano je članstvo koje vrijedi za oznaku id: od valjanih članstava s
// ključem kojem ime pripada (ime_i_kljuc.go) ono zadnje izdano (njegov opoziv
// ključem mreže ukida i starija istog ključa), ili nil kad nijedno ne vrijedi
func (p *poznataClanstva) izabrano(ctx context.Context, id string) *syncnet.Membership {
	var izabrano *syncnet.Membership
	for i := range p.sva {
		if m := &p.sva[i]; m.DeviceID == id && p.vrijedi(ctx, *m) {
			izabrano = p.izaberi(ctx, izabrano, m)
		}
	}
	return izabrano
}

// svaIzabrana su po oznaci računala članstva koja vrijede (izabrano), u
// jednom prolazu; isti sadržaj se provjerava jednom
func (p *poznataClanstva) svaIzabrana(ctx context.Context) map[string]*syncnet.Membership {
	out := map[string]*syncnet.Membership{}
	vrijedi := map[string]bool{}
	for i := range p.sva {
		m := &p.sva[i]
		k := kljucSadrzaja(*m)
		v, provjereno := vrijedi[k]
		if !provjereno {
			v = p.vrijedi(ctx, *m)
			vrijedi[k] = v
		}
		if v {
			out[m.DeviceID] = p.izaberi(ctx, out[m.DeviceID], m)
		}
	}
	return out
}

// izaberi je izabrano članstvo nakon valjanog članstva m istog imena: m kad
// izabranog još nema, ima isti ključ ili njegov ključ ima manju prednost
// (prednostKljuca), inače dosadašnje. Dva ključa su sukob i idu u dnevnik.
func (p *poznataClanstva) izaberi(ctx context.Context, izabrano, m *syncnet.Membership) *syncnet.Membership {
	if izabrano == nil || m.DeviceKey == izabrano.DeviceKey {
		return m
	}
	if p.prednostKljuca(ctx, *m).ispred(p.prednostKljuca(ctx, *izabrano)) {
		izabrano, m = m, izabrano
	}
	p.s.javiSukob(*izabrano, *m)
	return izabrano
}

// kljucSadrzaja je cijeli sadržaj potvrde kao niz: dvije potvrde s istim
// nizom vrijede ili ne vrijede jednako
func kljucSadrzaja(v any) string {
	b, _ := json.Marshal(v) // potvrde su strukture nizova i vremena, uvijek se daju zapisati
	return string(b)
}

// oznakaKljuca je oznaka računala kojem je pub ključ iz izabranog
// članstva, ili "" kad takvog nema. Isti ključ može stajati u članstvima
// više oznaka (preimenovano računalo zadrži ključ, a članstvo putuje bez
// provjere), pa se gleda od najnovije izdanog.
func (p *poznataClanstva) oznakaKljuca(ctx context.Context, pub ed25519.PublicKey) string {
	k := syncnet.PublicKeyString(pub)
	provjereno := map[string]bool{}
	for _, m := range slices.Backward(p.sva) {
		if m.DeviceKey != k || provjereno[m.DeviceID] {
			continue
		}
		provjereno[m.DeviceID] = true
		if iz := p.izabrano(ctx, m.DeviceID); iz != nil && iz.DeviceKey == k {
			return m.DeviceID
		}
	}
	return ""
}

// zaOpoziv su sva valjana članstva oznake id, svako jednom: opoziv imena
// ukida i drugo računalo koje ima valjano članstvo pod istim imenom, jer bi
// ono inače poslije zauzelo ime
func (p *poznataClanstva) zaOpoziv(ctx context.Context, id string) []syncnet.Membership {
	vidjeno := map[string]bool{}
	var out []syncnet.Membership
	for _, m := range p.sva {
		if m.DeviceID != id || vidjeno[m.Signature] || !p.vrijedi(ctx, m) {
			continue
		}
		vidjeno[m.Signature] = true
		out = append(out, m)
	}
	return out
}

// potpisanaImena su članstva oznake id čiji potpis do ključa mreže vrijedi
// u trenutku izdavanja, i istekla i opozvana: ključevi računala koja su to
// ime nosila
func (p *poznataClanstva) potpisanaImena(id string) []syncnet.Membership {
	var out []syncnet.Membership
	for _, m := range p.sva {
		if m.DeviceID == id && potpisDoMreze(p.mreza, m) {
			out = append(out, m)
		}
	}
	return out
}

// potpisDoMreze: potpis članstva do ključa mreže vrijedi u trenutku
// izdavanja; rok i opoziv se ne gledaju
func potpisDoMreze(mreza ed25519.PublicKey, m syncnet.Membership) bool {
	pub, err := syncnet.ParsePublicKey(m.DeviceKey)
	return err == nil && m.Verify(mreza, pub, m.IssuedAt) == nil
}

// vlastito je članstvo ovog čvora za njegov sadašnji ključ, zadnje izdano:
// od onih koja vrijede, a kad nijedno ne vrijedi, od neopozvanih čiji potpis
// do ključa mreže vrijedi u trenutku izdavanja. Isteklo članstvo tako ostaje
// vidljivo ovom računalu, da javi da je isteklo. Nil kad nema ni takvog.
func (p *poznataClanstva) vlastito(ctx context.Context) *syncnet.Membership {
	kljuc := p.s.node.PublicKey()
	var zadnje *syncnet.Membership
	for _, m := range slices.Backward(p.potpisanaImena(p.s.node.ID)) {
		if m.DeviceKey != kljuc {
			continue
		}
		if p.vrijedi(ctx, m) {
			return &m
		}
		if zadnje == nil && p.s.opozivClanstva(ctx, p.mreza, m) == nil {
			zadnje = &m
		}
	}
	return zadnje
}

// primljeniKljucevima su računala koja bez članstava koja su potpisali
// primatelji sa zadanim ključevima više nemaju članstvo koje vrijedi za
// njihov ključ: s opozivom ovlasti tih ključeva treba ih primiti ponovno
func (s *Service) primljeniKljucevima(ctx context.Context, kljucevi []string) ([]string, error) {
	p, err := s.ucitajClanstva(ctx)
	if err != nil {
		return nil, err
	}
	ostala := *p
	ostala.sva = slices.DeleteFunc(slices.Clone(p.sva), func(m syncnet.Membership) bool {
		return m.Primatelj != nil && slices.Contains(kljucevi, m.Primatelj.DeviceKey)
	})
	prije, poslije := p.svaIzabrana(ctx), ostala.svaIzabrana(ctx)
	var pogodjeni []string
	for _, id := range slices.Sorted(maps.Keys(prije)) {
		if o := poslije[id]; o == nil || o.DeviceKey != prije[id].DeviceKey {
			pogodjeni = append(pogodjeni, id)
		}
	}
	return pogodjeni, nil
}

// neopozvana je broj zadanih članstava koja nisu opozvana, ni ona ni
// ovlast njihova primatelja (opozivClanstva), i kad su istekla
func (p *poznataClanstva) neopozvana(ctx context.Context, clanstva []syncnet.Membership) int {
	n := 0
	for _, m := range clanstva {
		if p.s.opozivClanstva(ctx, p.mreza, m) == nil {
			n++
		}
	}
	return n
}

// izabranoClanstvo je članstvo koje vrijedi za računalo nodeID (izabrano).
// errNijeClan kad takvog nema ili ovaj čvor nije ni u jednoj mreži; greška
// čitanja baze nije ta presuda.
func (s *Service) izabranoClanstvo(ctx context.Context, nodeID string) (*syncnet.Membership, error) {
	p, err := s.ucitajClanstva(ctx)
	if err != nil {
		return nil, err
	}
	if m := p.izabrano(ctx, nodeID); m != nil {
		return m, nil
	}
	return nil, errNijeClan
}

// kljucClana je ključ koji računalo nodeID mora dokazati u razmjeni: ključ
// iz članstva koje za njega vrijedi (izabranoClanstvo). Zapis čvora
// (peers) za to ne vrijedi, jer ga piše i šalje bilo koji član. Istu
// funkciju trebaju i ključevi za WEB sync.
func (s *Service) kljucClana(ctx context.Context, nodeID string) (ed25519.PublicKey, error) {
	m, err := s.izabranoClanstvo(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	pub, _ := syncnet.ParsePublicKey(m.DeviceKey) // izabrano vrijedi, pa se ključ da pročitati
	return pub, nil
}

// oznakaDokazanog je oznaka računala koje je u razmjeni dokazalo ključ pub:
// onog kojem je pub ključ iz izabranog članstva, a kad takvog članstva
// ovdje nema, oznaka iz potvrde koju je pokazalo u certifikatu
// (clanPremaVjerodajnicama). "" kad nije član ili ovaj čvor nije ni u
// jednoj mreži. Po njoj vrata razmjene puštaju (trusted), a razmjena se
// bilježi tom računalu (peerByKey).
func (s *Service) oznakaDokazanog(ctx context.Context, pub ed25519.PublicKey, vj []byte) (string, error) {
	p, err := s.ucitajClanstva(ctx)
	if errors.Is(err, errNijeClan) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if id := p.oznakaKljuca(ctx, pub); id != "" {
		return id, nil
	}
	return p.clanPremaVjerodajnicama(ctx, pub, vj), nil
}

// clanPremaVjerodajnicama je oznaka iz potvrde koju je računalo s ključem
// pub pokazalo u certifikatu razmjene, kad potvrda vrijedi za našu mrežu i
// ime pripada tom ključu (imePokazanog); inače "". Tako se prima i član čija
// potvrda još nije stigla knjigom (primio ga je ovlašteni primatelj).
func (p *poznataClanstva) clanPremaVjerodajnicama(ctx context.Context, pub ed25519.PublicKey, vj []byte) string {
	var v vjerodajniceCvora
	if json.Unmarshal(vj, &v) != nil || v.Clanstvo == nil || p.s.provjeriClanstvo(ctx, p.mreza, *v.Clanstvo, pub) != nil {
		return ""
	}
	return p.imePokazanog(ctx, *v.Clanstvo)
}

// javiSukob zapisuje u dnevnik, jednom po imenu i ključu, kad pod istim
// imenom vrijede članstva dva računala; razmjena ide s prvim, kojem ime
// pripada (izaberi). Opoziv imena ukida oba (zaOpoziv), pa savjet kaže da
// se ono koje zadržava ime primi ponovno.
func (s *Service) javiSukob(prvo, drugo syncnet.Membership) {
	if _, vec := s.javljenSukob.LoadOrStore(drugo.DeviceID+"\x00"+drugo.DeviceKey, true); !vec {
		log.Printf("razmjena: pod imenom %s valjano članstvo imaju dva računala: ključ %.8s… (primio %s) i ključ %.8s… (primio %s); razmjena ide s prvim. Prednost ima računalo koje je primljeno ključem mreže, a inače ono koje je prije primljeno. Opoziv tog imena ukida članstvo obaju računala, pa nakon opoziva ponovno primi računalo koje zadržava ime, a drugo pod drugim imenom",
			prvo.DeviceID, prvo.DeviceKey, prvo.IssuedBy, drugo.DeviceKey, drugo.IssuedBy)
	}
}
