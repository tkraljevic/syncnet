package sync

import "time"

// ZadajSatOdbijenih daje čvoru u testu sat granice odbijenih i zapisa rupa
// (sadOdbijenih, sadRupa), da test iz peers_test zapiše stalno vrijeme
func (s *Service) ZadajSatOdbijenih(sat func() time.Time) { s.satOdbijenih = sat }
