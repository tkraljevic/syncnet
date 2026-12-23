#!/usr/bin/env python3
"""Stvara početni korpus (sjeme) ciljeva iz zajedničkih vektora (vektori/*.json).

Pokreće se iz bilo koje mape:

    python3 rust/fuzz/sjeme.py

Piše u rust/fuzz/corpus/<cilj>/ (ta je mapa u .gitignore). Postojeće datoteke korpusa
ne briše, samo dodaje sjeme. Gdje ciljevi biraju što rade prvim bajtom, sjeme ima taj
bajt ispred poruke.
"""

import base64
import hashlib
import io
import json
import struct
import zipfile
from pathlib import Path

FUZZ = Path(__file__).resolve().parent
VEKTORI = FUZZ.parent.parent / "vektori"
KORPUS = FUZZ / "corpus"

zice = json.loads((VEKTORI / "vektori-zice.json").read_text(encoding="utf-8"))
razgovor = json.loads((VEKTORI / "vektori-razgovora.json").read_text(encoding="utf-8"))
broj = 0


def pisi(cilj, ime, podaci):
    global broj
    if isinstance(podaci, str):
        podaci = podaci.encode("utf-8")
    mapa = KORPUS / cilj
    mapa.mkdir(parents=True, exist_ok=True)
    (mapa / ime).write_bytes(podaci)
    broj += 1


def okvir(podaci):
    return struct.pack(">I", len(podaci)) + podaci


def b(tekst):
    return tekst.encode("utf-8")


# Omotnice razgovora inačice 1, redak po redak.
omotnice = {
    k: v
    for k, v in razgovor.items()
    if isinstance(v, str) and v.startswith('{"kind"')
}
omotnice["omotnica"] = zice["omotnica"]
omotnice["odbijenica"] = zice["odbijenica"]
omotnice["odbijenicaPosebni"] = zice["posebniZnakovi"]["odbijenica"]
omotnice["odbijenicaRazdjelnici"] = zice["posebniZnakovi"]["odbijenicaSRazdjelnicima"]

# okvir: prvi bajt bira najveću duljinu (0 = zadana).
pisi("okvir", "signal", b"\x00" + bytes.fromhex(zice["signal"]["okvir"]))
pisi("okvir", "puls", b"\x00" + bytes.fromhex(zice["signal"]["okvirPulsa"]))
for ime, tekst in omotnice.items():
    pisi("okvir", ime, b"\x00" + okvir(b(tekst.rstrip("\n"))))

# razgovor_v1_redak: prvi bajt bira granicu po vrsti; svi redci zajedno su jedan razgovor.
for ime, tekst in omotnice.items():
    pisi("razgovor_v1_redak", ime, b"\x00" + b(tekst))
pisi("razgovor_v1_redak", "sve", b"\x03" + b("".join(omotnice.values())))
pisi("razgovor_v1_redak", "crlf", b"\x00" + b(zice["omotnica"].replace("\n", "\r\n")))

# razgovor_v1_poruke: prvi bajt bira vrstu poruke.
VRSTE_V1 = {
    "frontier": 1,
    "granica-odbijenih": 2,
    "rupe": 3,
    "delta": 4,
    "zelje": 5,
    "sadrzaj": 6,
    "done": 7,
}
for ime, tekst in omotnice.items():
    pisi("razgovor_v1_poruke", "omotnica-" + ime, b"\x00" + b(tekst.rstrip("\n")))
    env = json.loads(tekst)
    if env.get("kind") in VRSTE_V1 and "payload" in env:
        payload = json.dumps(env["payload"], ensure_ascii=False, separators=(",", ":"))
        pisi("razgovor_v1_poruke", ime, bytes([VRSTE_V1[env["kind"]]]) + b(payload))
        if env["kind"] == "delta":
            for i, v in enumerate(env["payload"]["versions"] or []):
                verzija = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
                pisi("razgovor_v1_poruke", f"{ime}-verzija{i}", b"\x08" + b(verzija))
        if env["kind"] == "frontier" and "wants" in env["payload"]:
            zelje = json.dumps(env["payload"]["wants"], separators=(",", ":"))
            pisi("razgovor_v1_poruke", ime + "-wants", b"\x09" + b(zelje))
        if env["kind"] == "rupe":
            for i, r in enumerate(env["payload"]["trazim"].values()):
                pisi("razgovor_v1_poruke", f"{ime}-rupa{i}", b"\x0a" + b(json.dumps(r)))
        if env["kind"] == "sadrzaj":
            for i, s in enumerate(env["payload"]["stavke"]):
                stavka = json.dumps(s, ensure_ascii=False, separators=(",", ":"))
                pisi("razgovor_v1_poruke", f"{ime}-stavka{i}", b"\x0b" + b(stavka))
pisi("razgovor_v1_poruke", "verzija", b"\x08" + b(razgovor["verzija"]))

# razgovor_v2: prvi bajt bira očekivanu vrstu, zatim okvir s omotnicom.
VRSTE_V2 = ["hello", "request", "page", "zelje", "sadrzaj", "done", "odbijeno"]
for ime, tekst in omotnice.items():
    env = json.loads(tekst)
    vrsta = env.get("kind")
    c = VRSTE_V2.index(vrsta) if vrsta in VRSTE_V2 else 0
    pisi("razgovor_v2", ime, bytes([c]) + okvir(b(tekst.rstrip("\n"))))
pozdrav = {
    "kind": "hello",
    "deviceId": "uredaj-a",
    "payload": {
        "protocol": zice["ulaz"]["protokol"],
        "program": "1.0.0",
        "mogucnosti": zice["mogucnosti"],
        "vrste": {"biljeske": 1},
    },
}
pisi("razgovor_v2", "hello", b"\x00" + okvir(b(json.dumps(pozdrav))))

# signal: 0 = poruka s potpisom, 1 i 2 = tijelo koje cilj sam potpiše; drugi bajt je vrsta.
tijelo = zice["signal"]["tijelo"]
potpisana = {
    "tijelo": base64.b64encode(b(tijelo)).decode(),
    "potpis": zice["signal"]["potpis"],
}
pisi("signal", "poruka", b"\x00\x00" + b(json.dumps(potpisana)))
pisi("signal", "tijelo-procitano", b"\x01\x00" + b(tijelo))
pisi("signal", "tijelo-kako-je-doslo", b"\x02\x00" + b(tijelo))
sinkro = json.loads(tijelo)
sinkro["pokusaj"] = 2
pisi("signal", "sinkro", b"\x01\x02" + b(json.dumps(sinkro)))

# udarac: 0 = paket sa žice, 1 = vrsta i brojač, 2 = brojači, 3 = sesija i tajne.
for strana in ("udarciA", "udarciB"):
    for paket in ("udarac7", "odgovor7"):
        pisi("udarac", f"{strana}-{paket}", b"\x00" + bytes.fromhex(zice[strana][paket]))
pisi("udarac", "izgradnja", b"\x01\x10" + struct.pack(">Q", 7) + b"\x03\x01")
pisi("udarac", "prozor", b"\x02" + bytes(range(1, 40)) + b"\xff\x01\x00" + bytes(range(3, 9)))
sesija = b(zice["ulaz"]["sesija"])
tajne = bytes.fromhex(zice["ulaz"]["tajnaPoziva"]) + bytes.fromhex(zice["ulaz"]["tajnaOdziva"])
pisi("udarac", "kljucevi", b"\x03" + bytes([len(sesija)]) + sesija + tajne)

# stun i udp_razvrstavanje: odgovori na upit vezanja (adrese iz dokumentacije).
MAGIC = 0x2112A442


def stun_odgovor(tx, atributi):
    tijelo = b"".join(
        struct.pack(">HH", vrsta, len(v)) + v + b"\x00" * (-len(v) % 4) for vrsta, v in atributi
    )
    return struct.pack(">HHI", 0x0101, len(tijelo), MAGIC) + tx + tijelo


def xor_adresa(ip, port, tx):
    maska = struct.pack(">I", MAGIC) + tx
    obitelj = 1 if len(ip) == 4 else 2
    xip = bytes(a ^ m for a, m in zip(ip, maska))
    return struct.pack(">BBH", 0, obitelj, port ^ (MAGIC >> 16)) + xip


tx = bytes(range(1, 13))
v4 = bytes([192, 0, 2, 1])
v6 = bytes.fromhex("20010db8000000000000000000000001")
odgovori = {
    "xor-v4": stun_odgovor(tx, [(0x0020, xor_adresa(v4, 4710, tx))]),
    "xor-v6": stun_odgovor(tx, [(0x0020, xor_adresa(v6, 4710, tx))]),
    "mapped-v4": stun_odgovor(tx, [(0x0001, struct.pack(">BBH", 0, 1, 4710) + v4)]),
    "oba": stun_odgovor(
        tx,
        [
            (0x8022, b"bilj"),
            (0x0001, struct.pack(">BBH", 0, 1, 4711) + v4),
            (0x0020, xor_adresa(v4, 4710, tx)),
        ],
    ),
    "upit": struct.pack(">HHI", 0x0001, 0, MAGIC) + tx,
}
for ime, paket in odgovori.items():
    pisi("stun", ime, paket)
    pisi("udp_razvrstavanje", ime, paket)
pisi("udp_razvrstavanje", "udarac", bytes.fromhex(zice["udarciA"]["udarac7"]))
pisi("udp_razvrstavanje", "quic", b"\xc0\x00\x00\x00\x01" + bytes(20))

# pronalazenje
pisi("pronalazenje", "proba", zice["pronalazenje"]["proba"])
pisi("pronalazenje", "proba-razmak", " " + zice["pronalazenje"]["proba"] + "\n")
pisi("pronalazenje", "beacon", zice["pronalazenje"]["beacon"])
beacon = json.loads(zice["pronalazenje"]["beacon"])
beacon.update({"pairPort": 4711, "meta": {"vrsta": "biljeske"}, "addr": "192.0.2.1"})
pisi("pronalazenje", "nadjeni", json.dumps(beacon))

# uparivanje_poruke: 0 = hello, 1 = SAS, 2 = potvrda.
up = zice["uparivanje"]
pisi("uparivanje_poruke", "hello", b"\x00" + b(up["hello"]))
pisi("uparivanje_poruke", "obveza", b"\x01" + b(up["porukaObveze"]))
pisi("uparivanje_poruke", "broj", b"\x01" + b(up["porukaBroja"]))
pozivatelj = bytes.fromhex(zice["ulaz"]["brojPozivatelja"])
oba = {
    "obveza": json.loads(up["porukaObveze"])["obveza"],
    "broj": base64.b64encode(pozivatelj).decode(),
}
pisi("uparivanje_poruke", "obveza-i-broj", b"\x01" + b(json.dumps(oba)))
pisi("uparivanje_poruke", "potvrda", b"\x02" + b(up["potvrda"]))

# uparivanje_tijek: bit 0 pozivatelj, bit 1 retci, bit 2 odobrenje.
broj_pozivatelja = json.dumps({"broj": base64.b64encode(pozivatelj).decode()})
pozivatelj_poruke = [up["hello"], up["porukaBroja"], up["potvrda"]]
slusalica_poruke = [up["hello"], up["porukaObveze"], broj_pozivatelja, up["potvrda"]]
for zastavice in range(8):
    poruke = pozivatelj_poruke if zastavice & 1 else slusalica_poruke
    if zastavice & 2:
        tok = b"".join(b(p) + b"\n" for p in poruke)
    else:
        tok = b"".join(okvir(b(p)) for p in poruke)
    pisi("uparivanje_tijek", f"zastavice{zastavice}", bytes([zastavice]) + tok)

# bundle_v2: 1 = zapečati, promijeni polje (drugi bajt) na mjestu (treći bajt), otvori.
for polje in range(9):
    pisi("bundle_v2", f"promjena{polje}", bytes([1, polje, 5]) + b"biljeska")
pisi("bundle_v2", "prazno", b"\x01\x00\x00")
prazan_paket = {
    "format_version": 2,
    "protocol": zice["ulaz"]["protokol"],
    "sender_pub_key": zice["ulaz"]["kljucA"],
    "recipient_pub_key": zice["ulaz"]["kljucB"],
    "ephemeral_x25519_pub": base64.b64encode(bytes(32)).decode(),
    "salt": base64.b64encode(bytes(16)).decode(),
    "nonce": base64.b64encode(bytes(12)).decode(),
    "ciphertext": base64.b64encode(bytes(16)).decode(),
    "signature": base64.b64encode(bytes(64)).decode(),
}
pisi("bundle_v2", "json", b"\x00" + b(json.dumps(prazan_paket)))

# povjerenje: 0 = članstvo, 1 = ovlast, 2 = opoziv, 3 = starija omotnica verzije.
pisi("povjerenje", "clanstvo-mreza", b"\x00" + b(zice["clanstvoKljucemMreze"]["zapis"]))
pisi("povjerenje", "clanstvo-primatelj", b"\x00" + b(zice["clanstvoOdPrimatelja"]["zapis"]))
pisi("povjerenje", "clanstvo-posebni", b"\x00" + b(zice["posebniZnakovi"]["clanstvo"]["zapis"]))
pisi("povjerenje", "ovlast", b"\x01" + b(zice["ovlast"]["zapis"]))
pisi("povjerenje", "ovlast-posebni", b"\x01" + b(zice["posebniZnakovi"]["ovlast"]["zapis"]))
pisi("povjerenje", "opoziv", b"\x02" + b(zice["opoziv"]["zapis"]))
starija = {
    "version_id": "v1",
    "entity": "biljeske",
    "entity_id": "biljeska-1",
    "node_id": "uredaj-a",
    "supersedes": "",
    "archived": False,
    "channel": "",
    "created_at": "2025-10-09T08:53:20Z",
    "created_at_unix": 1760000000,
    "schema_version": 1,
    "author_pub_key": zice["ulaz"]["kljucA"],
    "grant_ref": "",
    "payload": "{}",
    "signature": "",
}
pisi("povjerenje", "omotnica-verzije", b"\x03" + b(json.dumps(starija)))

# certifikat: 1 bez promjena je dobar certifikat; 2 = javni ključ.
pisi("certifikat", "dobar", b"\x01")
pisi("certifikat", "jedna-promjena", b"\x01\x00\x10\x00")
for ime in ("kljucA", "kljucB", "kljucMreze"):
    pisi("certifikat", ime, b"\x02" + b(zice["ulaz"][ime]))
pisi("certifikat", "kljuc-novi-red", b"\x02" + b(zice["ulaz"]["kljucA"][:20] + "\n" + zice["ulaz"]["kljucA"][20:]))

# tls_rukovanje: 4 = pravi ClientHello s promjenama (bez promjena prolazi do kraja čitanja).
pisi("tls_rukovanje", "client-hello", b"\x04")
pisi("tls_rukovanje", "client-hello-promjena", b"\x04\x00\x05\x00")
pisi("tls_rukovanje", "prazno-posluzitelj", b"\x00")

# go_json, go_base64, go_vrijeme
for ime, v in zice["potpisVerzije"].items():
    if isinstance(v, dict) and "ulaz" in v:
        pisi("go_json", ime, v["ulaz"]["payload"])
        pisi("go_json", ime + "-oblik", v["oblikSadrzaja"])
        pisi("go_vrijeme", ime, v["ulaz"]["created_at"])
for ime in ("manifest", "manifestRupe", "sadrzaji"):
    pisi("go_json", "cop-" + ime, razgovor["cop"][ime])
pisi("go_json", "potvrda", up["potvrda"])
pisi("go_json", "nevaljan-utf8", b'{"a":"\xff\xe2\x80","b":"\\ud800"}')

base64_tekstovi = {
    "kljucA": zice["ulaz"]["kljucA"],
    "kljucMreze": zice["ulaz"]["kljucMreze"],
    "potpisOvlasti": zice["ovlast"]["potpis"],
    "potpisSignala": zice["signal"]["potpis"],
    "potpisVerzije": zice["potpisVerzije"]["obicna"]["potpis"],
    "sol": razgovor["primanje"]["sol"],
}
for ime, tekst in base64_tekstovi.items():
    pisi("go_base64", ime, tekst)
pisi("go_base64", "novi-redovi", "iojj3XQJ8ZX9\r\nUtstPLpdcspn\nCb8dlBIb83SIAbQPb1w=")
pisi("go_base64", "visak-bitova", "QR==")

for ime, tekst in {
    "nula": "0001-01-01T00:00:00Z",
    "pomak": "2026-01-01T00:00:00.500+00:00",
    "zarez": "2026-01-01T00:00:00,1234567891-00:00",
    "pomak24": "2026-01-01T00:00:00+24:00",
    "sat-jedna-znamenka": "2026-01-01T1:00:00Z",
    "prijestupna": "2024-02-29T23:59:59.999999999+01:00",
}.items():
    pisi("go_vrijeme", ime, tekst)

# go_objekt: 0 = ime polja i ključ, ostalo: poruke čija se polja daju dvaput.
pisi("go_objekt", "ime", b"\x00\x07" + bytes([15, 14, 10, 20, 18, 0, 9]) + "POKU\u017fAJ".encode())
pisi("go_objekt", "kelvin", b"\x00\x03" + bytes([10, 4, 24]) + "\u212aey".encode())
pisi("go_objekt", "signal", b"\x01" + b(tijelo))
for ime, tekst in omotnice.items():
    env = json.loads(tekst)
    c = {"frontier": 2, "delta": 3, "sadrzaj": 4}.get(env.get("kind"))
    if c is not None:
        payload = json.dumps(env["payload"], ensure_ascii=False, separators=(",", ":"))
        pisi("go_objekt", ime, bytes([c]) + b(payload))
pisi("go_objekt", "wants", b'\x05{"all":true,"rules":[]}')
pisi("go_objekt", "hello", b"\x06" + b(up["hello"]))

# potpis_verzije: 0 = verzija kako je došla, 1 = verzija koju cilj potpiše, 2 = sadržaj.
for ime, v in zice["potpisVerzije"].items():
    if not (isinstance(v, dict) and "ulaz" in v):
        continue
    u = dict(v["ulaz"])
    payload = u.pop("payload")
    u["potpis"] = v["potpis"]
    u["kljuc_autora"] = v["kljucAutora"]
    tekst = json.dumps(u, ensure_ascii=False)[:-1] + ',"payload":' + payload + "}"
    pisi("potpis_verzije", ime, b"\x00" + b(tekst))
    pisi("potpis_verzije", ime + "-potpisi", b"\x01" + b(tekst))
    pisi("potpis_verzije", ime + "-sadrzaj", b"\x02" + b(payload))
obicna = zice["potpisVerzije"]["obicna"]["ulaz"]
for i, rub in enumerate(zice["potpisVerzije"]["rubovi"]):
    u = dict(obicna)
    payload = u.pop("payload")
    u["potpis"] = rub["potpis"]
    u["kljuc_autora"] = rub["kljuc_autora"]
    tekst = json.dumps(u, ensure_ascii=False)[:-1] + ',"payload":' + payload + "}"
    pisi("potpis_verzije", f"rub{i:02}-{rub['opis']}", b"\x00" + b(tekst))

# paket: 0 = ZIP kako je došao, 1 = zapisi koje cilj zapiše (drugi bajt su zastavice),
# 2 = promjene paketa vektora (po tri bajta), 3 = dijelovi s duljinom od dva bajta.
cop = razgovor["cop"]


def zip_paket(dijelovi, sazmi=True):
    buf = io.BytesIO()
    nacin = zipfile.ZIP_DEFLATED if sazmi else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", nacin) as z:
        for ime, podaci in dijelovi:
            z.writestr(ime, podaci)
    return buf.getvalue()


def dio(podaci):
    return struct.pack(">H", len(podaci)) + podaci


hello = hashlib.sha256(b"hello").hexdigest()
for ime, manifest in (("vektori", cop["manifest"]), ("vektori-rupe", cop["manifestRupe"])):
    dijelovi = [
        ("sadrzaj/" + hello, b"hello"),
        ("zapisi.jsonl", cop["zapisi"]),
        ("sadrzaji.json", cop["sadrzaji"]),
        ("manifest.json", manifest),
    ]
    pisi("paket", ime, b"\x00" + zip_paket(dijelovi))
    pisi("paket", ime + "-bez-sazimanja", b"\x00" + zip_paket(dijelovi, False))
pisi("paket", "zapisi", b"\x01\x00" + b(cop["zapisi"]))
pisi("paket", "zapisi-sadrzaj-rupe", b"\x01\x07" + b(cop["zapisi"]) + b("prilog\nkljuc \"rupe\"\u2028\n"))
pisi("paket", "vektori-bez-promjena", b"\x02\x00")
pisi("paket", "vektori-promjena", b"\x02\x01" + bytes([0, 40, 1, 1, 0, 0x20]))
for zastavice in (0, 2, 3, 6):
    dijelovi = dio(b(cop["zapisi"])) + dio(b(cop["sadrzaji"])) + b"hello"
    pisi("paket", f"dijelovi{zastavice}", b"\x03" + bytes([zastavice]) + dijelovi)

# go_navodnici: ključevi rupa i znakovi koje Go piše drukčije.
rupe = json.loads(cop["manifestRupe"])["rupe"]
for i, (kljuc, raspon) in enumerate(rupe.items()):
    pisi("go_navodnici", f"rupa{i}", kljuc)
    pisi("go_navodnici", f"rupa{i}-do", raspon["do"])
for ime, tekst in {
    "kose-crte": 'a"b\\c',
    "kontrolni": "\x07\x08\x0c\n\r\t\x0b\x00\x1f\x7f",
    "latin1": "\u00a0\u00ad\u010d\u0107\u017e",
    "razdjelnici": "kanal\u2028x\u2029",
    "izvan-bmp": "\U0001F600\U000E0001\U0010FFFF",
    "nedodijeljen": "\u0378\ufeff\u3000",
}.items():
    pisi("go_navodnici", ime, tekst)
pisi("go_navodnici", "nevaljan-utf8", b"a\xff\xe2\x80b")

# signal_puls: 0 = okvir, 1 = poruka, 2 = tijelo pulsa.
sig = zice["signal"]
pisi("signal_puls", "okvir", b"\x00" + bytes.fromhex(sig["okvir"]))
pisi("signal_puls", "okvir-pulsa", b"\x00" + bytes.fromhex(sig["okvirPulsa"]))
pisi("signal_puls", "poruka", b"\x01" + b(sig["poruka"]))
okvir_pulsa = bytes.fromhex(sig["okvirPulsa"])[4:]
pisi("signal_puls", "puls", b"\x01" + okvir_pulsa)
for ime, tekst in {
    "puls-bez-tijela": '{"vrsta":"puls"}',
    "puls-null": '{"vrsta":"puls","tijelo":null}',
    "puls-velika-slova": '{"VRSTA":"puls","Tijelo":{"ODGOVORI":true}}',
    "nepoznata-vrsta": '{"vrsta":"nova","tijelo":[1,"<a>"]}',
}.items():
    pisi("signal_puls", ime, b"\x01" + b(tekst))
for ime, tekst in {
    "odgovori": '{"odgovori":true}',
    "odgovori-dvaput": '{"ODGOVORI":true,"odgovori":false}',
    "null": "null",
    "prazno": "{}",
    "razmak": ' { "odgovori" : true } ',
}.items():
    pisi("signal_puls", "tijelo-" + ime, b"\x02" + b(tekst))

# oznake: dijelovi odvojeni nultim bajtom, retci s \n.
nase = "\n".join(zice["mogucnosti"])
njihove = "\n".join(zice["mogucnosti"] + ["razmjena/2", "web/1", "nepoznata/3", "Razmjena/1", "razmjena/01"])
pisi(
    "oznake",
    "popisi",
    b"\x00" + b("\x00".join([nase, njihove, "posrednik\nrelej", "relej\nnepoznata", "biljeske=1\nslike_v2=3\nLOS=1\nnula=0", "5"])),
)
frontier = json.loads(razgovor["frontier"])["payload"]
pisi("oznake", "frontier", b"\x01\x00" + b(json.dumps(frontier)))
pisi("oznake", "frontier-bez-znanja", b"\x01\x00" + b(json.dumps(json.loads(razgovor["frontierBezZnanja"])["payload"])))
pisi("oznake", "frontier-sa-satom", b"\x01\x00" + b(json.dumps(json.loads(razgovor["frontierSaSatom"])["payload"])))
pisi("oznake", "frontier-nemoguci-sat", b"\x01\x00" + b(json.dumps(json.loads(razgovor["frontierNemoguciSat"])["payload"])))
pisi("oznake", "vektori", b"\x02" + b(njihove))

# primanje: 0 = zahtjev, 1 = potvrda, 2 = zahtjev koji cilj zapečati, 3 = kod.
prim = razgovor["primanje"]
pisi("primanje", "zahtjev", b"\x00" + b(prim["zahtjev"]))
pisi("primanje", "potvrda", b"\x01" + b(prim["potvrda"]))
pisi("primanje", "zahtjev-za-pecat", b"\x02" + b(prim["zahtjevBajtovi"]))
kod = prim["kod"]
for ime, tekst in {"kod": kod, "kod-malim": " " + kod.lower().replace("-", " ") + " ", "kod-dugo-s": "\u017f\u017fSS-ss\u017f\u017f"}.items():
    pisi("primanje", ime, b"\x03" + b(tekst))

print(f"sjeme: {broj} datoteka u {KORPUS}")
