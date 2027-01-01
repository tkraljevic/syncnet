package ledger_test

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"github.com/tkraljevic/syncnet/go/ledger"
	_ "modernc.org/sqlite"
)

// Dva računala, svako sa svojom bazom. Prvo upiše bilješku, a drugo od
// njega dobije samo ono što još nema. U aplikaciji te verzije između
// računala nosi razmjena, koja im prije upisa provjeri i potpis.
func Example() {
	ctx := context.Background()
	prvo, bazaPrvog := novaKnjiga("racunalo-a")
	defer func() { _ = bazaPrvog.Close() }()
	drugo, bazaDrugog := novaKnjiga("racunalo-b")
	defer func() { _ = bazaDrugog.Close() }()

	biljeska := map[string]string{"tekst": "kupiti kruh"}
	if _, err := prvo.Record(ctx, bazaPrvog, "biljeske", "b-1", biljeska); err != nil {
		log.Fatal(err)
	}

	for range 2 {
		granica, err := drugo.Frontier(ctx) // što drugo već ima
		if err != nil {
			log.Fatal(err)
		}
		verzije, err := prvo.Delta(ctx, granica, nil, 100)
		if err != nil {
			log.Fatal(err)
		}
		upisano, err := drugo.Apply(ctx, verzije)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("upisano:", upisano)
	}

	zadnja, err := drugo.Latest(ctx, "biljeske", "b-1")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(zadnja.NodeID, string(zadnja.Payload))
	// Output:
	// upisano: 1
	// upisano: 0
	// racunalo-a {"tekst":"kupiti kruh"}
}

func novaKnjiga(ime string) (*ledger.Recorder, *sql.DB) {
	baza, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		log.Fatal(err)
	}
	baza.SetMaxOpenConns(1) // baza u memoriji živi u jednoj vezi
	if _, err := baza.Exec(ledger.Schema); err != nil {
		log.Fatal(err)
	}
	return ledger.New(baza, ime), baza
}
