package database

import "testing"

func TestPageQueryBoundsAndExistingCallers(t *testing.T) {
	query, err := PageQuery("SELECT id FROM records ORDER BY id")
	if err != nil || query != "SELECT id FROM records ORDER BY id" {
		t.Fatalf("unpaged query changed: %q %v", query, err)
	}
	query, err = PageQuery("SELECT id FROM records ORDER BY id", Page{Number: 3, Size: 25})
	if err != nil || query != "SELECT id FROM records ORDER BY id LIMIT 25 OFFSET 50" {
		t.Fatalf("incorrect page: %q %v", query, err)
	}
	for _, page := range []Page{{0, 25}, {-1, 25}, {1000001, 25}, {1, 0}, {1, 101}} {
		if _, err := PageQuery("SELECT 1", page); err == nil {
			t.Fatalf("accepted invalid page %#v", page)
		}
	}
}
