package adresabaze

import "testing"

// Zaključava točne adrese baze za sva četiri oblika koje koriste peers i
// sadrzaj: Adresa(put) (izvoz arhive), SamoZaCitanje(put) (uvoz arhive),
// Adresa s query_only i busy_timeout (čitanje ključa čvora) i ZaPisanje s
// journal_mode(WAL) (baza sadržaja). Tablica zaključava točne nizove: jedan
// znak razlike i baza se otvori s drugim postavkama ili na drugom putu.
//
// SamoZaCitanje, za razliku od Adresa i ZaPisanje, uvijek dodaje „file:” i
// šifrira put, i za „:memory:” i za put koji već počinje s „file:”.
func TestOblikAdresaBaze(t *testing.T) {
	for _, s := range []struct {
		put, adresa, samoCitanje, kljucCvora, zaPisanje string
	}{
		{
			put:         "/podaci/gocop.db",
			adresa:      "file:/podaci/gocop.db",
			samoCitanje: "file:/podaci/gocop.db?mode=ro",
			kljucCvora:  "file:/podaci/gocop.db?_pragma=query_only(1)&_pragma=busy_timeout(5000)",
			zaPisanje:   "file:/podaci/gocop.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_txlock=immediate",
		},
		{
			put:         `C:\Podaci\goCOP\gocop.db`,
			adresa:      `file:C:\Podaci\goCOP\gocop.db`,
			samoCitanje: `file:C:\Podaci\goCOP\gocop.db?mode=ro`,
			kljucCvora:  `file:C:\Podaci\goCOP\gocop.db?_pragma=query_only(1)&_pragma=busy_timeout(5000)`,
			zaPisanje:   `file:C:\Podaci\goCOP\gocop.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_txlock=immediate`,
		},
		{
			put:         "/podaci/Moji podaci #1 %20?da/arhiva.db",
			adresa:      "file:/podaci/Moji podaci %231 %2520%3Fda/arhiva.db",
			samoCitanje: "file:/podaci/Moji podaci %231 %2520%3Fda/arhiva.db?mode=ro",
			kljucCvora:  "file:/podaci/Moji podaci %231 %2520%3Fda/arhiva.db?_pragma=query_only(1)&_pragma=busy_timeout(5000)",
			zaPisanje:   "file:/podaci/Moji podaci %231 %2520%3Fda/arhiva.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_txlock=immediate",
		},
		{
			put:         ":memory:",
			adresa:      ":memory:",
			samoCitanje: "file::memory:?mode=ro",
			kljucCvora:  ":memory:?_pragma=query_only(1)&_pragma=busy_timeout(5000)",
			zaPisanje:   ":memory:?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_txlock=immediate",
		},
		{
			put:         "file:proba?mode=memory",
			adresa:      "file:proba?mode=memory",
			samoCitanje: "file:file:proba%3Fmode=memory?mode=ro",
			kljucCvora:  "file:proba?mode=memory&_pragma=query_only(1)&_pragma=busy_timeout(5000)",
			zaPisanje:   "file:proba?mode=memory&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_txlock=immediate",
		},
		{
			put:         "file:/podaci/gocop.db",
			adresa:      "file:/podaci/gocop.db",
			samoCitanje: "file:file:/podaci/gocop.db?mode=ro",
			kljucCvora:  "file:/podaci/gocop.db?_pragma=query_only(1)&_pragma=busy_timeout(5000)",
			zaPisanje:   "file:/podaci/gocop.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_txlock=immediate",
		},
	} {
		if a := Adresa(s.put); a != s.adresa {
			t.Errorf("Adresa(%q)\n  = %q\ntreba %q", s.put, a, s.adresa)
		}
		if a := SamoZaCitanje(s.put); a != s.samoCitanje {
			t.Errorf("SamoZaCitanje(%q)\n  = %q\ntreba %q", s.put, a, s.samoCitanje)
		}
		if a := Adresa(s.put, "_pragma=query_only(1)", "_pragma=busy_timeout(5000)"); a != s.kljucCvora {
			t.Errorf("Adresa(%q, query_only, busy_timeout)\n  = %q\ntreba %q", s.put, a, s.kljucCvora)
		}
		if a := ZaPisanje(s.put, "_pragma=journal_mode(WAL)"); a != s.zaPisanje {
			t.Errorf("ZaPisanje(%q, journal_mode(WAL))\n  = %q\ntreba %q", s.put, a, s.zaPisanje)
		}
	}
}
