package adresabaze

// SamoZaCitanje je adresa baze koju SQLite otvara samo za čitanje.
//
// „?mode=ro” iza običnog puta driver (modernc) odbaci i bazu otvori i za
// pisanje; SQLite ga poštuje tek u adresi koja počinje s „file:”. Veza koja
// je trebala samo čitati tako može i pisati, a baza koje nema nastane
// prazna. Zato SamoZaCitanje uvijek dodaje „file:” i šifrira put, i za
// „:memory:” i za put koji već počinje s „file:”. U adresi „?” počinje
// postavke, „#” završava put, a „%” uvodi šifrirani znak, pa se ti znakovi
// u imenu mape šifriraju. Ostale postavke dopisuju se s „&”, npr.
// SamoZaCitanje(put)+"&_pragma=busy_timeout(3000)".
func SamoZaCitanje(put string) string {
	return "file:" + sifrirajPut.Replace(put) + "?mode=ro"
}
