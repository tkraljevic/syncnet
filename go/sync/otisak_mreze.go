package sync

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Mrežu određuje njezin ključ, a naziv je samo natpis: dvije mreže mogu se
// zvati isto. Zato se uz naziv pokazuje kratki otisak ključa mreže, da ljudi
// na dva računala usporede jesu li u istoj mreži. Otisak je samo za prikaz;
// ne ide na žicu, u knjigu ni u bazu.

// OtisakKljucaMreze je kratki otisak javnog ključa mreže zapisanog kao tekst
// (razmjena.PublicKeyString), u istom obliku kao otisak ključa čvora na
// ovjerenom aktu (models.Akt.OtisakKljuca): prvih šest bajtova SHA-256
// sažetka, velikim slovima, u tri skupine po četiri znaka (npr.
// "3F9A 0C1D 77E2"). Bez ključa je prazan.
func OtisakKljucaMreze(kljuc string) string {
	if kljuc == "" {
		return ""
	}
	h := sha256.Sum256([]byte(kljuc))
	x := strings.ToUpper(hex.EncodeToString(h[:6]))
	return x[:4] + " " + x[4:8] + " " + x[8:]
}

// Otisak je kratki otisak ključa mreže za prikaz uz naziv (OtisakKljucaMreze)
func (n *Network) Otisak() string {
	if n == nil {
		return ""
	}
	return OtisakKljucaMreze(n.PublicKey)
}
