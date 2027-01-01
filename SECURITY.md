# Sigurnost

English: [SECURITY.en.md](SECURITY.en.md)

syncnet je alfa. Vanjski sigurnosni pregled nije napravljen, pa se na ovaj
kod ne oslanjajte za ništa što mora biti sigurno.

## Podržane inačice

Podržava se samo zadnje izdanje. Ispravci idu u granu `main` i u sljedeće
izdanje.

## Prijava ranjivosti

Ranjivost ne prijavljujte javnim issueom. Prijavite je kroz GitHubovo
privatno prijavljivanje ranjivosti na ovom repozitoriju: kartica
**Security**, zatim **Report a vulnerability**.

U prijavi napišite što ste našli, kako se to ponovi i na kojem commitu.
Prijava je vidljiva samo vama i održavateljima repozitorija dok se ne
objavi.

## Što biblioteka štiti

Što syncnet štiti, od koga i što ne štiti, piše u
[modelu prijetnji](docs/MODEL-PRIJETNJI.md).

## Fuzz testovi

Popis ciljeva i vrijeme rada: rust/fuzz/README.md.
