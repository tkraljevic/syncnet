package syncnet

// Rubovi ovlasti, vjerodajnica u certifikatu i dogovora koda: svaka
// pokvarena karika mora pasti, i to razumljivom greškom.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOvlastVrijediSamoZaSvojuMrezuIRok(t *testing.T) {
	mreza, _ := NewNetwork("Probna")
	druga, _ := NewNetwork("Druga")
	ured := kljuc(t)
	o, err := mreza.Ovlasti("ured", ured.Public().(ed25519.PublicKey), "cop", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sad := time.Now()
	if err := o.Verify(mreza.Public, sad); err != nil {
		t.Fatalf("valjana ovlast: %v", err)
	}
	for ime, err := range map[string]error{
		"druga mreža":     o.Verify(druga.Public, sad),
		"prije izdavanja": o.Verify(mreza.Public, o.IssuedAt.Add(-time.Minute)),
		"nakon isteka":    o.Verify(mreza.Public, o.ExpiresAt.Add(time.Minute)),
	} {
		if !errors.Is(err, ErrOvlast) {
			t.Errorf("%s: %v", ime, err)
		}
	}
	krivotvorena := o
	krivotvorena.ExpiresAt = o.ExpiresAt.Add(time.Hour)
	if err := krivotvorena.Verify(mreza.Public, sad); !errors.Is(err, ErrOvlast) {
		t.Errorf("produžena ovlast: %v", err)
	}
	if _, err := PublicNetwork("Probna", mreza.Public).Ovlasti("x", ured.Public().(ed25519.PublicKey), "cop", time.Hour); err == nil {
		t.Error("ovlast bez privatnog ključa mreže")
	}

	zona := time.FixedZone("CEST", 2*3600)
	u := Ovlast{IssuedAt: time.Date(2026, 10, 4, 12, 0, 0, 0, zona), ExpiresAt: time.Date(2028, 10, 4, 12, 0, 0, 0, zona)}.UTC()
	if u.IssuedAt.Location() != time.UTC || u.IssuedAt.Hour() != 10 || u.ExpiresAt.Location() != time.UTC {
		t.Errorf("UTC: %v %v", u.IssuedAt, u.ExpiresAt)
	}
}

func TestPrimateljNeIzdajeDuljeOdOvlasti(t *testing.T) {
	mreza, _ := NewNetwork("Probna")
	ured := kljuc(t)
	uredJavni := ured.Public().(ed25519.PublicKey)
	o, err := mreza.Ovlasti("ured", uredJavni, "cop", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	novi := kljuc(t).Public().(ed25519.PublicKey)
	m, err := AdmitAs(ured, o, "pperic-thinkpad", novi, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !m.ExpiresAt.Equal(o.ExpiresAt) {
		t.Errorf("članstvo %v traje dulje od ovlasti %v", m.ExpiresAt, o.ExpiresAt)
	}
	if _, err := AdmitAs(kljuc(t), o, "pperic-thinkpad", novi, time.Hour); err == nil {
		t.Error("tuđi ključ prima s tuđom ovlašću")
	}
	istekla := o
	istekla.IssuedAt, istekla.ExpiresAt = time.Now().Add(-3*time.Hour), time.Now().Add(-time.Hour)
	if _, err := AdmitAs(ured, istekla, "pperic-thinkpad", novi, time.Hour); err == nil {
		t.Error("istekla ovlast prima")
	}
}

// Ključ mreže potpiše ovlast s neispravnim ključem primatelja: lanac pada,
// i ne panicira
func TestOvlastSNeispravnimKljucemPrimatelja(t *testing.T) {
	mreza, _ := NewNetwork("Probna")
	sad := time.Now().UTC().Truncate(time.Second)
	o := Ovlast{Network: PublicKeyString(mreza.Public), DeviceID: "ured", DeviceKey: "nije-kljuc", IssuedBy: "cop",
		IssuedAt: sad.Add(-time.Hour), ExpiresAt: sad.Add(time.Hour)}
	o.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(mreza.private, o.signedBytes()))
	novi := kljuc(t).Public().(ed25519.PublicKey)
	m := Membership{Network: o.Network, DeviceID: "pperic-thinkpad", DeviceKey: PublicKeyString(novi), IssuedBy: "ured",
		IssuedAt: sad, ExpiresAt: sad.Add(time.Hour), Primatelj: &o, Signature: base64.StdEncoding.EncodeToString(make([]byte, 64))}
	if err := m.Verify(mreza.Public, novi, sad); !errors.Is(err, ErrBadSignature) {
		t.Errorf("neispravan ključ primatelja: %v", err)
	}
}

func TestCertifikatNosiTrenutneVjerodajnice(t *testing.T) {
	k := kljuc(t)
	if cfg, err := tlsConfigS(k, "testproto", nil); err != nil || len(cfg.Certificates) != 1 || cfg.GetCertificate != nil {
		t.Fatalf("bez vjerodajnica: %v", err)
	}
	trenutne := []byte(`{"clanstvo":{"deviceId":"a"}}`)
	cfg, err := tlsConfigS(k, "testproto", func() []byte { return trenutne })
	if err != nil {
		t.Fatal(err)
	}
	prvi, err := cfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	ponovno, _ := cfg.GetClientCertificate(nil)
	if prvi != ponovno {
		t.Error("isti certifikat nije zapamćen")
	}
	if got := peerVjerodajnice(prvi.Certificate); string(got) != string(trenutne) {
		t.Errorf("vjerodajnice: %q", got)
	}
	trenutne = []byte(`{"clanstvo":{"deviceId":"b"}}`)
	novi, _ := cfg.GetCertificate(nil)
	if novi == prvi || string(peerVjerodajnice(novi.Certificate)) != string(trenutne) {
		t.Error("promijenjene vjerodajnice nisu ušle u certifikat")
	}
}

// certSURI je samopotpisan certifikat s proizvoljnim URI-jem
func certSURI(t *testing.T, u *url.URL) [][]byte {
	t.Helper()
	k := kljuc(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{der}
}

func TestVjerodajniceIzTudjegCertifikataSeOgradjuju(t *testing.T) {
	for ime, certs := range map[string][][]byte{
		"bez certifikata": nil,
		"nije certifikat": {[]byte("smeće")},
		"drugi URI":       certSURI(t, &url.URL{Scheme: "https", Host: "cop.example.test"}),
		"drugi urn":       certSURI(t, &url.URL{Scheme: "urn", Opaque: "isbn:953"}),
		"nije base64":     certSURI(t, &url.URL{Scheme: "urn", Opaque: prefiksVjerodajnica + "***"}),
		"preduge":         certSURI(t, &url.URL{Scheme: "urn", Opaque: prefiksVjerodajnica + strings.Repeat("A", najveceVjerodajnice*2)}),
	} {
		if got := peerVjerodajnice(certs); got != nil {
			t.Errorf("%s: %q", ime, got)
		}
	}
}

// lazniSugovornik odigra Hello i zatim zadanu ulogu u dogovoru koda; bez
// uloge odmah zatvori vezu (nestane)
func lazniSugovornik(t *testing.T, c *tls.Conn, uloga func(enc *json.Encoder, dec *json.Decoder)) {
	t.Helper()
	defer c.Close()
	if c.Handshake() != nil {
		return
	}
	enc, dec := json.NewEncoder(c), json.NewDecoder(c)
	var h Hello
	if dec.Decode(&h) != nil {
		return
	}
	_ = enc.Encode(Hello{Protocol: "app", DeviceID: "lazni", SAS: sasInacica})
	if uloga == nil {
		return
	}
	uloga(enc, dec)
	_, _ = io.Copy(io.Discard, c)
}

// Pozivatelj odbija slušalicu koja pošalje broj krive duljine ili nestane
func TestPozivateljOdbijaPokvarenuSlusalicu(t *testing.T) {
	for ime, uloga := range map[string]func(enc *json.Encoder, dec *json.Decoder){
		"kratak broj": func(enc *json.Encoder, dec *json.Decoder) {
			var m sasPoruka
			_ = dec.Decode(&m)
			_ = enc.Encode(sasPoruka{Broj: []byte{1, 2, 3}})
		},
		"nestane": nil,
	} {
		t.Run(ime, func(t *testing.T) {
			cfg, _ := tlsConfig(kljuc(t), "app")
			ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err == nil {
					lazniSugovornik(t, c.(*tls.Conn), uloga)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := Dial(ctx, kljuc(t), Identity{Protocol: "app", DeviceID: "pravi"}, ln.Addr().String()); err == nil {
				t.Fatal("uparivanje s pokvarenom slušalicom je prošlo")
			}
		})
	}
}

// Slušalica odbija pozivatelja čija obveza nije sažetak
func TestSlusalicaOdbijaKrivuObvezu(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gotovo, adresa := cekajUparivanje(t, ctx, kljuc(t), Identity{Protocol: "app", DeviceID: "slusalica"})
	cfg, _ := tlsConfig(kljuc(t), "app")
	c, err := tls.Dial("tcp", adresa, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	enc, dec := json.NewEncoder(c), json.NewDecoder(c)
	_ = enc.Encode(Hello{Protocol: "app", DeviceID: "varalica", SAS: sasInacica})
	var h Hello
	_ = dec.Decode(&h)
	_ = enc.Encode(sasPoruka{Obveza: []byte("prekratko")})
	select {
	case r := <-gotovo:
		err := r.err
		if !errors.Is(err, ErrObveza) {
			t.Fatalf("želim ErrObveza, dobio %v", err)
		}
	case <-ctx.Done():
		t.Fatal("slušalica nije prekinula uparivanje")
	}
}

// pisacKojiPada prihvati n pisanja, a zatim javlja grešku (prekinuta veza)
type pisacKojiPada struct{ n int }

func (p *pisacKojiPada) Write(b []byte) (int, error) {
	if p.n <= 0 {
		return 0, errors.New("veza prekinuta")
	}
	p.n--
	return len(b), nil
}

// razgovor je dogovor koda u kojem druga strana pošalje zadane poruke, a
// moja pisanja nakon zadanog broja padaju
func razgovor(pisanja int, poruke ...sasPoruka) sasRazgovor {
	var b strings.Builder
	for _, p := range poruke {
		x, _ := json.Marshal(p)
		b.Write(x)
		b.WriteByte('\n')
	}
	citac := &ograniceniCitac{r: strings.NewReader(b.String())}
	return sasRazgovor{enc: json.NewEncoder(&pisacKojiPada{n: pisanja}), dec: json.NewDecoder(citac), citac: citac, protocol: "app"}
}

// Dogovor koda prekinut u bilo kojem koraku je greška, nikad kod
func TestDogovorKodaPrekinutUKoraku(t *testing.T) {
	broj := make([]byte, velicinaBroja)
	moj := make([]byte, velicinaBroja)
	obveza := obvezaZa("app", broj)
	for ime, s := range map[string]struct {
		r          sasRazgovor
		pozivatelj bool
	}{
		"pozivatelj: obveza se ne pošalje":       {razgovor(0), true},
		"pozivatelj: broj slušalice ne stigne":   {razgovor(1), true},
		"pozivatelj: otkrivanje se ne pošalje":   {razgovor(1, sasPoruka{Broj: broj}), true},
		"slušalica: obveza ne stigne":            {razgovor(1), false},
		"slušalica: broj se ne pošalje":          {razgovor(0, sasPoruka{Obveza: obveza}), false},
		"slušalica: otkrivanje ne stigne":        {razgovor(1, sasPoruka{Obveza: obveza}), false},
		"slušalica: otkriven broj krive duljine": {razgovor(1, sasPoruka{Obveza: obveza}, sasPoruka{Broj: []byte{1}}), false},
	} {
		var err error
		if s.pozivatelj {
			_, err = s.r.kaoPozivatelj(moj)
		} else {
			_, err = s.r.kaoSlusalica(moj)
		}
		if err == nil {
			t.Errorf("%s: prošlo", ime)
		}
	}
	// pošten razgovor sa strane slušalice prolazi
	if got, err := razgovor(1, sasPoruka{Obveza: obveza}, sasPoruka{Broj: broj}).kaoSlusalica(moj); err != nil || !bytes.Equal(got, broj) {
		t.Errorf("pošten razgovor: %v", err)
	}
}

func TestPozdravRubovi(t *testing.T) {
	id := Identity{Protocol: "app", DeviceID: "ja"}
	hello := func(h Hello) *json.Decoder {
		x, _ := json.Marshal(h)
		return json.NewDecoder(strings.NewReader(string(x)))
	}
	citac := &ograniceniCitac{r: strings.NewReader("")}
	if _, err := razmijeniHello(json.NewEncoder(&pisacKojiPada{}), hello(Hello{Protocol: "app", SAS: sasInacica}), citac, id); err == nil {
		t.Error("pozdrav se nije poslao, a prošlo je")
	}
	ok := func() *json.Encoder { return json.NewEncoder(&pisacKojiPada{n: 1}) }
	if _, err := razmijeniHello(ok(), json.NewDecoder(strings.NewReader("")), citac, id); err == nil || !strings.Contains(err.Error(), "not waiting to pair") {
		t.Errorf("druga strana šuti: %v", err)
	}
	if _, err := razmijeniHello(ok(), json.NewDecoder(strings.NewReader("x")), citac, id); err == nil || !strings.Contains(err.Error(), "reading the peer's hello") {
		t.Errorf("pokvaren pozdrav: %v", err)
	}
	if _, err := razmijeniHello(ok(), hello(Hello{Protocol: "drugo", SAS: sasInacica}), citac, id); !errors.Is(err, ErrWrongProtocol) {
		t.Errorf("drugi protokol: %v", err)
	}
	if _, err := razmijeniHello(ok(), hello(Hello{Protocol: "app"}), citac, id); !errors.Is(err, ErrStaroUparivanje) {
		t.Errorf("stariji program: %v", err)
	}
}

// Članstvo koje je primatelj izdao kad mu ovlast više nije vrijedila
func TestClanstvoIzvanRokaOvlasti(t *testing.T) {
	mreza, _ := NewNetwork("Probna")
	ured := kljuc(t)
	o, err := mreza.Ovlasti("ured", ured.Public().(ed25519.PublicKey), "cop", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	novi := kljuc(t).Public().(ed25519.PublicKey)
	m := Membership{Network: o.Network, DeviceID: "pperic-thinkpad", DeviceKey: PublicKeyString(novi), IssuedBy: "ured",
		IssuedAt: o.ExpiresAt.Add(time.Hour), ExpiresAt: o.ExpiresAt.Add(2 * time.Hour), Primatelj: &o}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(ured, m.signedBytes()))
	if err := m.Verify(mreza.Public, novi, m.IssuedAt); !errors.Is(err, ErrOvlast) {
		t.Errorf("članstvo izdano nakon isteka ovlasti: %v", err)
	}
}

// Dar uz potvrdu koji se ne da zapisati: uparivanje pada, druga strana ne
// dobiva ništa
func TestPotvrdaSNezapisivimDarom(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	slusano, adresa := cekajUparivanje(t, ctx, kljuc(t), Identity{Protocol: "app", DeviceID: "A"})
	nazvano, err := Dial(ctx, kljuc(t), Identity{Protocol: "app", DeviceID: "B"}, adresa)
	if err != nil {
		t.Fatal(err)
	}
	a := (<-slusano).res
	if a == nil {
		t.Fatal("slušalica nije dočekala uparivanje")
	}
	gotovo := make(chan bool, 1)
	go func() {
		ok, _, _ := a.Finish(true, nil)
		gotovo <- ok
	}()
	if ok, _, err := nazvano.Finish(true, make(chan int)); ok || err == nil {
		t.Errorf("nezapisiv dar: ok=%v err=%v", ok, err)
	}
	if <-gotovo {
		t.Error("druga strana je uparena bez potvrde")
	}
}

// Primatelj sam upisuje trenutak izdavanja i rok: istekla ovlast ne smije
// izdavati članstva s datumom unatrag ni s rokom duljim od ovlasti
func TestClanstvoNeTrajeDuljeOdOvlasti(t *testing.T) {
	mreza, _ := NewNetwork("Probna")
	ured := kljuc(t)
	o, err := mreza.Ovlasti("ured", ured.Public().(ed25519.PublicKey), "cop", 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	novi := kljuc(t).Public().(ed25519.PublicKey)
	potpisano := func(izdano, istek time.Time) Membership {
		m := Membership{Network: o.Network, DeviceID: "pperic-thinkpad", DeviceKey: PublicKeyString(novi), IssuedBy: "ured",
			IssuedAt: izdano.UTC().Truncate(time.Second), ExpiresAt: istek.UTC().Truncate(time.Second), Primatelj: &o}
		m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(ured, m.signedBytes()))
		return m
	}
	sad := o.IssuedAt.Add(time.Hour)
	unatrag := potpisano(o.IssuedAt.Add(time.Minute), o.ExpiresAt.Add(365*24*time.Hour))
	for ime, s := range map[string]struct {
		m   Membership
		sad time.Time
	}{
		"dulje od ovlasti, nakon isteka ovlasti": {unatrag, o.ExpiresAt.Add(24 * time.Hour)},
		"dulje od ovlasti, dok ovlast vrijedi":   {unatrag, sad},
		"bez roka":                               {potpisano(o.IssuedAt.Add(time.Minute), time.Time{}), sad},
		"izdano u budućnosti":                    {potpisano(sad.Add(2*time.Hour), o.ExpiresAt), sad},
	} {
		if err := s.m.Verify(mreza.Public, novi, s.sad); !errors.Is(err, ErrOvlast) {
			t.Errorf("%s: %v", ime, err)
		}
	}
	if err := potpisano(sad.Add(30*time.Minute), o.ExpiresAt).Verify(mreza.Public, novi, sad); err != nil {
		t.Errorf("unutar tolerancije satova: %v", err)
	}
	if err := potpisano(o.IssuedAt.Add(time.Minute), o.ExpiresAt).Verify(mreza.Public, novi, sad); err != nil {
		t.Errorf("članstvo do isteka ovlasti: %v", err)
	}
}

// OvlastiOd potpisuje ovlast sa zadanim trenutkom izdavanja, na sekundu i u
// UTC-u; rok se računa od tog trenutka, a bez privatnog ključa mreže nema
// ovlasti
func TestOvlastiOdZadanogTrenutka(t *testing.T) {
	mreza, err := NewNetwork("Probna")
	if err != nil {
		t.Fatal(err)
	}
	ured := kljuc(t)
	od := time.Date(2026, 10, 30, 14, 0, 5, 700_000_000, time.FixedZone("CET", 3600))
	o, err := mreza.OvlastiOd("ured", ured.Public().(ed25519.PublicKey), "cop", od, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 10, 30, 13, 0, 5, 0, time.UTC); !o.IssuedAt.Equal(want) || o.IssuedAt.Location() != time.UTC || !o.ExpiresAt.Equal(want.Add(time.Hour)) {
		t.Errorf("izdano %v, ističe %v", o.IssuedAt, o.ExpiresAt)
	}
	if err := o.Verify(mreza.Public, o.IssuedAt); err != nil {
		t.Errorf("ovlast od zadanog trenutka: %v", err)
	}
	if err := o.Verify(mreza.Public, o.IssuedAt.Add(-time.Second)); !errors.Is(err, ErrOvlast) {
		t.Errorf("ovlast prije zadanog trenutka: %v", err)
	}
	if _, err := PublicNetwork("Probna", mreza.Public).OvlastiOd("x", ured.Public().(ed25519.PublicKey), "cop", od, time.Hour); err == nil {
		t.Error("ovlast bez privatnog ključa mreže")
	}
}

// Članstvo od zadanog trenutka: ključem mreže na sekundu u UTC-u, a
// primatelj samo dok mu ovlast u tom trenutku vrijedi
func TestAdmitOdZadanogTrenutka(t *testing.T) {
	mreza, err := NewNetwork("Probna")
	if err != nil {
		t.Fatal(err)
	}
	laptop := kljuc(t).Public().(ed25519.PublicKey)
	od := time.Now().Add(10*time.Second + 700*time.Millisecond)
	m, err := mreza.AdmitOd("laptop", laptop, "cop", od, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if want := od.UTC().Truncate(time.Second); !m.IssuedAt.Equal(want) || m.IssuedAt.Location() != time.UTC || !m.ExpiresAt.Equal(want.Add(time.Hour)) {
		t.Errorf("izdano %v, ističe %v", m.IssuedAt, m.ExpiresAt)
	}
	if err := m.Verify(mreza.Public, laptop, time.Now()); err != nil {
		t.Errorf("članstvo od zadanog trenutka: %v", err)
	}
	if _, err := PublicNetwork("Probna", mreza.Public).AdmitOd("x", laptop, "cop", od, time.Hour); err == nil {
		t.Error("članstvo bez privatnog ključa mreže")
	}

	ured := kljuc(t)
	o, err := mreza.Ovlasti("ured", ured.Public().(ed25519.PublicKey), "cop", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m, err = AdmitAsOd(ured, o, "laptop", laptop, od, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !m.IssuedAt.Equal(od.UTC().Truncate(time.Second)) || !m.ExpiresAt.Equal(o.ExpiresAt) {
		t.Errorf("primatelj: izdano %v, ističe %v", m.IssuedAt, m.ExpiresAt)
	}
	if err := m.Verify(mreza.Public, laptop, time.Now()); err != nil {
		t.Errorf("primatelj: članstvo od zadanog trenutka: %v", err)
	}
	for _, izvan := range []time.Time{o.IssuedAt.Add(-time.Second), o.ExpiresAt.Add(time.Second)} {
		if _, err := AdmitAsOd(ured, o, "laptop", laptop, izvan, time.Hour); err == nil {
			t.Errorf("primatelj: članstvo od %v, izvan ovlasti", izvan)
		}
	}
}
