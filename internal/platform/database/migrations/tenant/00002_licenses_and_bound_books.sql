-- +goose Up
CREATE TABLE licenses (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    license_number TEXT COLLATE NOCASE,
    license_type TEXT NOT NULL CHECK (license_type IN ('dealer', 'manufacturer', 'importer', 'collector', 'personal')),
    expiration_date TEXT,
    premises_address TEXT,
    city TEXT,
    state_code TEXT,
    postal_code TEXT,
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (length(display_name) BETWEEN 1 AND 120),
    CHECK (license_number IS NULL OR length(license_number) BETWEEN 3 AND 64),
    CHECK (expiration_date IS NULL OR expiration_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    CHECK (state_code IS NULL OR length(state_code) = 2),
    CHECK (length(created_by_user_id) = 36)
) STRICT;

CREATE UNIQUE INDEX licenses_number_unique
    ON licenses (license_number)
    WHERE license_number IS NOT NULL;

CREATE INDEX licenses_expiration_date
    ON licenses (expiration_date)
    WHERE expiration_date IS NOT NULL;

CREATE TABLE bound_books (
    id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    display_name TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('handgun', 'long_gun', 'nfa', 'mixed', 'custom')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'closed')),
    created_by_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (length(id) = 36),
    CHECK (length(display_name) BETWEEN 1 AND 120),
    CHECK (length(created_by_user_id) = 36),
    UNIQUE (license_id, display_name)
) STRICT;

CREATE INDEX bound_books_license_status
    ON bound_books (license_id, status, display_name);

CREATE TABLE book_sequences (
    book_id TEXT PRIMARY KEY REFERENCES bound_books(id) ON DELETE CASCADE,
    next_record_number INTEGER NOT NULL DEFAULT 1 CHECK (next_record_number > 0)
) STRICT;

-- +goose Down
DROP TABLE book_sequences;
DROP TABLE bound_books;
DROP TABLE licenses;