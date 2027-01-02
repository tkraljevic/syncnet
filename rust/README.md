# syncnet u Rustu

Opća biblioteka u Rustu: Ed25519 identitet i TLS 1.3 certifikati, SAS uparivanje,
ovlasti/članstvo/opozivi usklađeni s goCOP-ovim vektorima žice, pronalaženje u
lokalnoj mreži, STUN, UDP probijanje, signal (tijelo poziva, vanjska poruka i
puls), okvir poruke, kodek inačice 1 razgovora, oznake mogućnosti i dogovor,
potpis autora nad verzijom, paket za prijenos datotekom, primanje na daljinu i
potpisani paket `bundle_v2`.

```sh
cargo test
```

Testovi čitaju zajedničke vektore iz mape [vektori](../vektori/README.md),
pod imenom protokola koje je u njima. U `src/wire/vectors.rs` za svaki vektor
piše koji ga test provjerava. Popisi onoga što Rust iz vektora ne može dobiti
(`DIFFERENCES` i `DIFFERENCES_CONVERSATION`) danas su prazni. Test pada ako se
u vektorima pojavi nešto čega nema ni na jednom popisu.

Fuzz ciljevi su u mapi [fuzz](fuzz/README.md).

## Promjene javnog oblika

Ovdje pišu promjene zbog kojih aplikacija mora mijenjati svoj kod. Uz one prije
prvog izdanja (`v0.1.0-alfa`) piše datum.

Nakon `v0.1.0-alfa`:

- Novo je `names::Memberships`: čije je ime kad su pod njim dva ključa. Isto
  pravilo daje članstvo iz knjige (`holder`), odlučuje o onome koje računalo
  pokaže u certifikatu (`accepts_shown`) i o potpisu autora (`may_sign`).
  Aplikacija koja članstva bira sama neka prijeđe na njega, inače se može
  razići s računalima na Gou.

25. 12. 2026.:

- Novo je `wire::received::check`: smije li primljena verzija u knjigu.
  Aplikacija koja prima verzije zove ga za svaku prije upisa, a neispravnu
  izostavi i nastavi razgovor. Koje vrste zapisa nose svoje vrijeme kaže u
  `wire::record_time::RecordTimes`. Potpis autora provjerava se zasebno.

23. 12. 2026.:

- `PairingSessionSlot::take_pending` prima kod koji je čovjek usporedio i vraća
  `Result`. Uz drugi kod vraća `PairingError::OtherCode`, a uparivanje i dalje
  čeka odluku. Kod se uzima sa zaslona na kojem je čovjek potvrdio, a ne
  ponovno iz `snapshot`. Uparivanje se odbija sa `stop_listening`, bez koda.
- `PairingSessionSlot::dial` odmah prekida čekanje, i kad poziv ne uspije.
  Drugi poziv na istu adresu dok prvi traje vraća grešku, a poziv na drugu
  adresu zamijeni prvi.
- `PairingSessionSlot::start_listening` prekida vlastiti poziv koji traje, a
  `stop_listening` ga ne dira. `stop_listening` se smije zvati iz bilo koje
  dretve, i izvan Tokija.
- `PairingError` ima nove vrijednosti `AlreadyPairing`, `Superseded`,
  `NoPendingPairing` i `OtherCode`. Kao vrijednost ih vraća samo
  `take_pending`; `dial` i `start_listening` i dalje vraćaju tekst greške.
- Aplikacija koja u uparivanju izdaje članstvo zove `finish_after_peer` umjesto
  `finish`: članstvo složi tek kad druga strana potvrdi. Treba li ova strana
  čekati, kaže `waits_for_peer`. Pozivatelj koji smije primati to najavi u
  `PairIdentity::meta` ključem `META_ADMITS`.
- `PairingError` uz to ima `MustNotWait`, `Application` i
  `AnswerNotAcknowledged`. Uz zadnju je članstvo složeno, ali se ne zna je li
  stiglo.
- `Revocation::revokes_membership` kaže opoziva li opoziv zadano članstvo.
  Aplikacija mu daje samo opozive čija oznaka zapisa počinje s
  `<vrsta>:<publicKey>:`.

## Što još ostaje za dovršiti

- logika razgovora inačice 1 i opća knjiga dolaze u sljedećoj fazi. Biblioteka
  danas ima kodek i tipove poruka inačice 1 te oznake mogućnosti i dogovor, ali
  razgovor ne vodi. Korake iza oznaka `granica-odbijenih/1`, `rupe/1` i
  `potpis-verzije/1` zasad mora sama provesti aplikacija koja te oznake
  najavljuje. Prijedlog inačice 2 opisan je u
  [docs/PROTOKOL-V2.md](../docs/PROTOKOL-V2.md);
- potpis autora nad verzijom isti je kao u Gou (`wire::version_signature`),
  ali ga ništa drugo u biblioteci još ne poziva;
- oznaku vjerodajnica mora moći zadati aplikacija neovisno o imenu protokola.
  Danas je ona uvijek `<protokol>:vjerodajnice:`, a goCOP je drži stalnom i uz
  drugo ime protokola;
- zadani port pronalaženja (`DEFAULT_DISCOVERY_PORT`) ne smije biti vezan uz
  jednu aplikaciju;
- korisničke rečenice u greškama treba u potpunosti svesti na kodove kako bi
  tekstove pisala aplikacija.
