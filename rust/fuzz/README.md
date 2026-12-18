# Fuzz ciljevi

Ovdje su ciljevi za `cargo fuzz` (libFuzzer). Svaki cilj daje nasumične bajtove
jednom dijelu biblioteke koji čita ono što pošalje druga strana: okvir, redak
razgovora, poruku signala, paket, certifikat i slično. Gdje ima smisla, cilj
ne provjerava samo da nema panike nego i jedno svojstvo, npr. da poruka
pročitana, napisana i ponovno pročitana daje isto.

Mapa je zaseban paket s praznim `[workspace]`, pa je `cargo test` u `rust/` ne
gradi.

## Pokretanje

Treba noćni Rust i `cargo-fuzz` (0.13):

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
```

Iz mape `rust/`:

```sh
python3 fuzz/sjeme.py                       # početni korpus iz vektori/*.json
cargo +nightly fuzz list                    # popis ciljeva
cargo +nightly fuzz run okvir               # bez kraja, dok se ne prekine
cargo +nightly fuzz run okvir -- -max_total_time=600
```

`sjeme.py` piše u `fuzz/corpus/<cilj>/` i ništa ne briše. Korpus, nalazi
(`fuzz/artifacts/`) i mapa gradnje nisu u repozitoriju. Pad se ponovi ovako:

```sh
cargo +nightly fuzz run okvir fuzz/artifacts/okvir/crash-...
```

Gradnja se može usmjeriti u drugu mapu s `--target-dir <mapa>`.

Mnogi ciljevi prvim bajtom biraju što rade s ostatkom (vrstu poruke, način
rada). Ključevi, ime protokola i vrijeme uzimaju se iz `vektori/vektori-zice.json`,
pa poruke iz vektora prolaze i potpis i provjere iza njega.

Dva cilja trebaju ulaz koji knjižnica inače nema. Oba postoje samo uz značajku
`fuzzing` (`rust/Cargo.toml`) i ne mijenjaju ponašanje knjižnice:

- `pairing::fuzz_pairing_after_tls` pokreće iste korake kao `dial_pairing_on` i
  `accept_pairing_on`, ali na bilo kojem toku;
- `admission::ProofKey::fuzz_from_bytes` i `Confirmation::fuzz_read_with_key`
  čitaju potvrdu primanja kao `Confirmation::read`, ali s danim ključem dokaza,
  jer scrypt traje desetinke sekunde po ulazu.

Cilj `paket` preskače ulaze veće od 32 KB. ZIP se raspakira i do tisuću puta
veći, a ograničenja knjižnice (stotine MB) daleko su iznad onoga što libFuzzer
može držati u memoriji.

## Ciljevi

| Cilj | Što čita | Svojstvo |
|---|---|---|
| `okvir` | `wire::frame::read_frame`, `read_frame_async` | oba čitača daju isto; pročitani okvir napisan je početak ulaza |
| `razgovor_v1_redak` | `conversation_v1::read_line_bytes`, `read_line_message`, `EnvelopeV1::parse_payload` po vrsti | redak bez `\n` i unutar granice; omotnica i sadržaj napisani pa pročitani daju isto |
| `razgovor_v1_poruke` | `go_text::from_slice` za svaku poruku inačice 1 (omotnica, frontier, granica-odbijenih, rupe, delta, zelje, sadrzaj, done, verzija, wants, rupa, stavka) | napisano, pročitano pa napisano je isto |
| `razgovor_v2` | `conversation::receive_envelope_up_to`, `expect_envelope`, `decode_payload`, `ConversationHello::sanitize_received` | odbijenica u granici; očišćeni hello u granicama; omotnica zadržava vrstu, razlog, kod i uređaj |
| `signal` | `SignedSignalMessage` i `SignalBody` (`go_text::from_slice`), `verify_signed_signal` | tijelo potpisano ključem iz vektora prolazi do provjera iza potpisa; druga ista poruka je ponavljanje; nepovjerljiv pošiljatelj je odbijen |
| `udarac` | `PunchKeys::verify_packet`, `is_punch_packet`, `punch_session_id`, `PunchWindow::accept`, `PunchKeys::derive` | prihvaćeni paket je onaj koji je druga strana izgradila; promjena bilo kojeg bajta ruši paket; brojač se prima samo jednom |
| `stun` | `stun::parse_binding_response`, `is_stun`, `transaction_id` | pročitana adresa, napisana kao odgovor poslužitelja, čita se ista; tuđa transakcija se ne čita |
| `udp_razvrstavanje` | razvrstavanje u `udp_mux` (`is_punch_packet`, `is_stun` i njihove oznake) | paket udarca ili STUN-a nikad ne izgleda kao QUIC |
| `pronalazenje` | proba kako je čita `announce_on`, odgovor kako ga čita `discover_on` (`Beacon`, `FoundPeer`) | beacon napisan pa pročitan je isti |
| `uparivanje_poruke` | `PairHello`, `SasWireMessage`, `PairConfirm`, `verify_sas_commit` | napisano, pročitano pa napisano je isto |
| `uparivanje_tijek` | koraci uparivanja nakon TLS-a (`fuzz_pairing_after_tls`), u okvirima i u retcima, kao pozivatelj i kao slušalica, pa `PendingPairing::finish` | druga strana ima isti protokol, SAS je šest znamenki, odbijeno uparivanje nema sadržaja |
| `bundle_v2` | `ProtectedBundleV2` iz JSON-a i `open` | zapečaćeni paket se otvara samo primatelju; promjena bilo kojeg polja ruši otvaranje |
| `povjerenje` | `Membership`, `Ovlast`, `Revocation` (`go_text::from_slice`), `SignedVersionEnvelope`, njihove provjere i `verify_admitter_chain` | zapis napisan pa pročitan je isti, potpisuje iste bajtove i jednako prolazi provjeru |
| `certifikat` | `identity::verify_peer_cert_der`, `parse_public_key_bytes`, `parse_public_key` | dobar certifikat daje ključ i vjerodajnice; pod drugim protokolom je tuđi |
| `tls_rukovanje` | `tls::accept_exchange_on`, `handshake_pairing_server`, `dial_exchange_on`, `handshake_pairing_client`, i pravi ClientHello s promjenama | samo da nema panike |
| `go_json` | `go_json::go_raw_json_vec`, `go_text::utf8`, `go_text::from_slice::<RawJson>` | pisanje je stalno; pročitani sirovi JSON zna se i napisati |
| `go_objekt` | `go_object::name_matches` i čitanje struktura sa svim vrstama polja | imena polja kao u Gou; objekt čija su sva polja dana dvaput čita se kao objekt sam |
| `go_base64` | `go_base64::decode_std` | `\r` i `\n` ne broje; od kanonskog teksta razlikuje se samo zadnji znak; što čita strogi čitač, čita i Go |
| `go_vrijeme` | `go_time::parse`, `from_json`, `to_go_text`, `trust::rfc3339_unix::parse_utc` | vrijeme napisano kako ga piše Go čita se kao isti trenutak; ponovno pisanje ništa ne mijenja |
| `potpis_verzije` | `VersionV1`, `version_signature::verify_version_v1`, `sign_version`, `payload_digest` | verzija koju čvor proslijedi jednako prolazi provjeru potpisa; potpisana ovdje prolazi |
| `paket` | paket za prijenos datotekom: `PackageReader::open`, manifest, `verify_signature`, `read_records`, `check_contents`, `read_content`; ZIP kako je došao, napisan ovdje, napisan pa promijenjen, ili složen od dijelova iz ulaza | manifest napisan pa pročitan potpisuje isti tekst; napisani paket čita se kakav je napisan; promijenjeni paket s valjanim potpisom ima iste zapise; popis po stavkama isti je kao popis u cjelini |
| `go_navodnici` | `go_quote::quote`, `is_print` (ključevi i rasponi rupa u potpisanom tekstu paketa) | tekst u navodnicima čita se natrag kao tekst, po Goovim pravilima zamjena |
| `signal_puls` | `read_signal_frame`, `read_signal_frame_async`, `SignalEnvelope::from_bytes`, `body`, `signed_message`, `pulse_wants_answer` | oba čitača daju isto; poruka pročitana, napisana i ponovno pročitana je ista i stane u okvir; puls traži odgovor samo kad mu se tijelo čita s `odgovori` |
| `oznake` | `capabilities::parse_tag`, `negotiate`, `Knowledge::cleaned_with` (i iz frontiera), `unknown_tags_with`, `our_capabilities` na tuđim popisima | pročitana oznaka piše se ista; dogovor je isti s obje strane; spremljene oznake daju isti dogovor i ponovno čišćenje ih ne mijenja |
| `primanje` | `Request::read`, potvrda primanja (`fuzz_read_with_key`), `check_for`, `normalize_code` | zahtjev i potvrda napisani pa pročitani su isti; zahtjev zapečaćen ovdje se čita i dokaz vrijedi; potvrda izdana ovdje vrijedi |

## Vrijeme rada

Ovdje se upisuje svako dulje pokretanje: koliko je trajalo i je li nešto
nađeno. Kratka provjera da cilj radi ne upisuje se.

| Cilj | Datum | Sekundi | Izvršenja | Nalazi |
|---|---|---|---|---|
| `bundle_v2` | 18. 12. 2026. | 181 | 590761 | nema |
| `certifikat` | 18. 12. 2026. | 181 | 1860587 | nema |
| `go_base64` | 18. 12. 2026. | 181 | 1718993 | nema |
| `go_json` | 18. 12. 2026. | 181 | 1842901 | nema |
| `go_navodnici` | 18. 12. 2026. | 121 | 842391 | nema |
| `go_objekt` | 18. 12. 2026. | 181 | 1472165 | nema |
| `go_vrijeme` | 18. 12. 2026. | 181 | 1896827 | nema |
| `okvir` | 18. 12. 2026. | 181 | 1755987 | nema |
| `oznake` | 18. 12. 2026. | 121 | 659313 | nema |
| `paket` | 18. 12. 2026. | 121 | 112715 | nema |
| `potpis_verzije` | 18. 12. 2026. | 181 | 1183393 | nema |
| `povjerenje` | 18. 12. 2026. | 181 | 954144 | nema |
| `primanje` | 18. 12. 2026. | 121 | 635060 | nema |
| `pronalazenje` | 18. 12. 2026. | 181 | 1086180 | nema |
| `razgovor_v1_poruke` | 18. 12. 2026. | 181 | 1009112 | nema |
| `razgovor_v1_redak` | 18. 12. 2026. | 181 | 322914 | nema |
| `razgovor_v2` | 18. 12. 2026. | 181 | 1618123 | nema |
| `signal` | 18. 12. 2026. | 181 | 539287 | nema |
| `signal_puls` | 18. 12. 2026. | 121 | 606708 | nema |
| `stun` | 18. 12. 2026. | 181 | 1853948 | nema |
| `tls_rukovanje` | 18. 12. 2026. | 181 | 318655 | nema |
| `udarac` | 18. 12. 2026. | 121 | 845485 | nema |
| `udp_razvrstavanje` | 18. 12. 2026. | 121 | 1266930 | nema |
| `uparivanje_poruke` | 18. 12. 2026. | 121 | 643297 | nema |
| `uparivanje_tijek` | 18. 12. 2026. | 121 | 407570 | nema |

Pokretanje 18. 12. 2026.: svih 20 ciljeva išlo je jedan za drugim, bez
`-jobs` i `-workers`, s `-max_total_time=180` i `-timeout=10`, a ostalo kako
libFuzzer postavlja sam. Zadnja četiri cilja išla su 120 s jer je računalo bilo
zauzeto drugim poslom. Nije nađen nijedan pad, timeout ni oom, pa drugog kruga
nakon popravaka nije bilo.

Pokretanje istog dana za pet novih ciljeva (`paket`, `go_navodnici`,
`signal_puls`, `oznake`, `primanje`): jedan za drugim, s `-max_total_time=120`
i `-timeout=10`. Nije nađen nijedan pad, timeout ni oom. `paket` je pušten
dvaput, jer se cilj nakon prvog kruga (107606 izvršenja, bez nalaza) još malo
mijenjao; u tablici je drugi krug.
