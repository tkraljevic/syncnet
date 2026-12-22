package sync

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/tkraljevic/syncnet/go"
	"github.com/tkraljevic/syncnet/go/internal/ispitnabaza"
	"github.com/tkraljevic/syncnet/go/ledger"
)

// Datoteka ključa mreže bez zapisa u bazi (baza nastala iznova) ne smije
// zaustaviti osnivanje: osnivanje je preuzme, a ne pregazi.
func TestOsnivanjePreuzimaZateceniKljuc(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gocop.db")
	database, err := ispitnabaza.BazaIzPredloska(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	stari, err := syncnet.NewNetwork("stara")
	if err != nil {
		t.Fatal(err)
	}
	if err := syncnet.SaveKey(filepath.Join(dir, NetworkKeyFileName), stari.Private()); err != nil {
		t.Fatal(err)
	}
	n, err := LoadNode(dbPath, "ured", "ured", "test")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(database, ledger.New(database, "ured"), n, Ports{})
	if err != nil {
		t.Fatal(err)
	}
	if svc.NetworkInfo() != nil {
		t.Fatal("bez zapisa u bazi čvor ne smije biti u mreži")
	}
	if err := svc.CreateNetwork(ctx, "probna mreža"); err != nil {
		t.Fatalf("osnivanje uz zatečeni ključ: %v", err)
	}
	info := svc.NetworkInfo()
	if info == nil || !info.CanAdmit || info.Name != "probna mreža" {
		t.Fatalf("mreža: %+v", info)
	}
	if info.PublicKey != syncnet.PublicKeyString(stari.Public) {
		t.Error("osnivanje nije preuzelo zatečeni ključ")
	}
}

// Naziv upisan u postavke nakon uparivanja mora doći i do drugih čvorova, a
// javne adrese koje su drugi upisali pritom ostaju.
func TestOsvjeziSebeMijenjaSamoNaziv(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gocop.db")
	database, err := ispitnabaza.BazaIzPredloska(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	n, err := LoadNode(dbPath, "laptop", "laptop-a", "test")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(database, ledger.New(database, "laptop"), n, Ports{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.OsvjeziSebe(ctx); err != nil {
		t.Fatalf("bez zapisa: %v", err)
	}
	if p, _ := svc.GetPeer(ctx, "laptop"); p != nil {
		t.Fatal("bez zatečenog zapisa ne smije nastati novi")
	}
	if err := svc.SavePeer(ctx, Peer{NodeID: "laptop", Name: "staro-ime", PublicKey: n.PublicKey(), Addresses: []string{"https://primjer.example"}, IsBootstrap: true}); err != nil {
		t.Fatal(err)
	}
	if err := svc.OsvjeziSebe(ctx); err != nil {
		t.Fatal(err)
	}
	p, _ := svc.GetPeer(ctx, "laptop")
	if p == nil || p.Name != "laptop-a" || len(p.Addresses) != 1 || !p.IsBootstrap {
		t.Errorf("zapis nakon osvježavanja: %+v", p)
	}
}
