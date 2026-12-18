package adresabaze

// TrajniUpis stoji na kraju adrese svake baze u koju se piše; takvu adresu
// slaže ZaPisanje. Potvrđen upis ne smije nestati ni kad se računalo sruši
// ili nestane struje.
//
// Na Macu to vrijedi samo za pad sustava. Ondje fsync ne prazni predmemoriju
// samog diska, pa nestanak struje ili prisilno gašenje i dalje mogu odnijeti
// zadnje upise, a bazu i pokvariti. Kvar baze spriječio bi tek
// checkpoint_fullfsync(1), a gubitak upisa fullfsync(1); oboje je znatno
// sporije, pa ovdje nije uključeno.
const TrajniUpis = "_pragma=synchronous(FULL)"
