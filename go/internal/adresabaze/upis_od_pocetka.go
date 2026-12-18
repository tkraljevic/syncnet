package adresabaze

// UpisOdPocetka dopisuje se, uz TrajniUpis, na kraj adrese svake baze u koju
// se piše. Transakcija (BeginTx) tada pravo pisanja traži odmah na početku
// (BEGIN IMMEDIATE), a ne tek kod prvog upisa.
//
// Obična transakcija koja je najprije čitala, a onda htjela pisati, pada s
// „database is locked” bez čekanja kad u isto vrijeme piše netko drugi:
// SQLite tada ne čeka busy_timeout, jer bi upis išao preko stanja koje
// transakcija nije vidjela. Ovako druga transakcija na početku pričeka da
// prva završi. Transakcija sa sql.TxOptions{ReadOnly: true} ostaje obična i
// nikoga ne čeka.
const UpisOdPocetka = "_txlock=immediate"
