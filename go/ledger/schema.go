package ledger

// Schema je tablica knjige verzija. Ugrađuje se u InitSchema aplikacije, a
// testovi je koriste izravno.
//
// version_id je UUIDv7 — leksikografski poredak jednak je vremenskom, pa
// "ORDER BY version_id" daje redoslijed nastanka bez oslanjanja na zidne
// satove čvorova, koji na terenu nisu usklađeni.
//
// channel je kanal verzije: prazan za ono što drže svi čvorovi (ustroj,
// registri, djelatnici), inače "vrsta/područje/godina" za očitanja i dnevnike,
// koje čvor prati po izboru. Postojećim bazama stupac dodaje migracija.
//
// potpis i kljuc_autora su potpis autora verzije i javni ključ kojim je
// potpisana, oba base64; prazni za verziju bez potpisa. primljeno je kad je
// ovo računalo verziju primilo; potpisanoj vlastitoj verziji to je
// created_at. NULL je za sve otprije stupca i za vlastitu verziju upisanu
// bez potpisa. Postojećim bazama dodaje ih ista migracija kao channel.
//
// Bazi starijoj od stupca channel aplikacija ga mora dodati prije nego što
// izvede Schema: idx_versions_channel inače ne nastane, a naredba padne.
//
// Indeksi su dio sheme, isti u svakoj izvedbi. Aplikacija smije dodati
// svoje, ali ne pod imenom odavde.
const Schema = `
CREATE TABLE IF NOT EXISTS record_versions (
	version_id TEXT PRIMARY KEY,
	entity TEXT NOT NULL,
	entity_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	supersedes TEXT NOT NULL DEFAULT '',
	archived INTEGER NOT NULL DEFAULT 0,
	payload TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	schema_version INTEGER NOT NULL DEFAULT 1,
	channel TEXT NOT NULL DEFAULT '',
	potpis TEXT NOT NULL DEFAULT '',
	kljuc_autora TEXT NOT NULL DEFAULT '',
	primljeno DATETIME
);
CREATE INDEX IF NOT EXISTS idx_versions_entity ON record_versions(entity, entity_id, version_id);
CREATE INDEX IF NOT EXISTS idx_versions_node ON record_versions(node_id, version_id);
-- granica (najveća oznaka po autoru i kanalu), delta, sažimanje i rupe: bez
-- njega svaka razmjena čita cijelu knjigu
CREATE INDEX IF NOT EXISTS idx_versions_channel ON record_versions(node_id, channel, version_id);
-- zapisi novije sheme su rijetki; djelomičan indeks ih nađe bez prolaska knjige
CREATE INDEX IF NOT EXISTS idx_versions_shema ON record_versions(entity, schema_version) WHERE schema_version > 1;
-- i brisanja su rijetka; obnova površine njime nađe obrisan zapis koji još
-- stoji u tablici bez čitanja svih verzija očitanja
CREATE INDEX IF NOT EXISTS idx_versions_arhivirane ON record_versions(entity, entity_id, version_id) WHERE archived = 1;
-- verzija koja je u poretku ispred one koju zamjenjuje nastane samo uz krivi
-- sat; djelomičan indeks nađe nestale ispravke bez prolaska knjige
CREATE INDEX IF NOT EXISTS idx_versions_nestale ON record_versions(entity, entity_id, version_id) WHERE supersedes > version_id;
`
