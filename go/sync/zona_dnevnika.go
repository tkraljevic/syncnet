package sync

import "time"

// PostaviZonuDnevnika zadaje zonu u kojoj dnevnik razmjene piše datume.
// Bez nje datumi su u UTC-u.
func (s *Service) PostaviZonuDnevnika(z *time.Location) {
	s.zonaDnevnika.Store(z)
}

// ZonaDnevnika je zona datuma u dnevniku razmjene: zadana
// (PostaviZonuDnevnika), inače UTC
func (s *Service) ZonaDnevnika() *time.Location {
	if z := s.zonaDnevnika.Load(); z != nil {
		return z
	}
	return time.UTC
}

// datumDnevnika je dan za dnevnik razmjene, npr. 3. 10. 2026.
func (s *Service) datumDnevnika(t time.Time) string {
	return t.In(s.ZonaDnevnika()).Format("2. 1. 2006.")
}
