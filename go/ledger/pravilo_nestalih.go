package ledger

import (
	"encoding/json"
	"maps"
	"slices"
)

// Nestao javlja je li ispravak nestao, tj. pokazuje li zapis i dalje onu
// izmjenu koju je ispravak u času pisanja zamijenio. Povijest su verzije
// zapisa od najnovije prema najstarijoj, bez onih čije se vrijeme nastanka ne
// da pročitati.
type Nestao func(ispravak Version, povijest []Version) bool

// PostaviNestao zadaje pravilo za nestao ispravak vrsti zapisa o kojoj ne
// odlučuje uvijek zadnja verzija. Vrijedi za popis nestalih, oznaku
// pregledanog i brisanje jedne verzije. Sažimanje i brisanje kanala i dalje
// gledaju samo zadnju verziju, pa je pravilo za vrste koje se ne sažimaju i
// ne idu u kanal koji se briše. Zove se pri pokretanju. Nil ga ukida.
func PostaviNestao(entity string, pravilo Nestao) {
	shemeMu.Lock()
	defer shemeMu.Unlock()
	if pravilo == nil {
		delete(nestali, entity)
		return
	}
	nestali[entity] = pravilo
}

func praviloNestalih(entity string) Nestao {
	shemeMu.RLock()
	defer shemeMu.RUnlock()
	return nestali[entity]
}

// entitetiSPravilomNestalih su entiteti iz PostaviNestao, kao JSON za upit
func entitetiSPravilomNestalih() string {
	shemeMu.RLock()
	defer shemeMu.RUnlock()
	b, _ := json.Marshal(slices.Sorted(maps.Keys(nestali))) // imena su obični nizovi, Marshal ne pada
	return string(b)
}
