package database

import (
	"errors"
	"fmt"
)

type Page struct {
	Number int
	Size   int
}

func (page Page) Validate() error {
	if page.Number < 1 || page.Number > 1000000 || page.Size < 1 || page.Size > 100 {
		return errors.New("page must be between 1 and 1000000 and page size between 1 and 100")
	}
	return nil
}

// PageQuery leaves existing unpaged callers unchanged.
func PageQuery(query string, pages ...Page) (string, error) {
	if len(pages) == 0 {
		return query, nil
	}
	if len(pages) != 1 {
		return "", errors.New("exactly one page may be requested")
	}
	page := pages[0]
	if err := page.Validate(); err != nil {
		return "", err
	}
	return query + fmt.Sprintf(" LIMIT %d OFFSET %d", page.Size, (page.Number-1)*page.Size), nil
}
