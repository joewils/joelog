package database

import (
	"context"
	"database/sql"
	"errors"
)

type transactionKey struct{}

type transactionContext struct {
	db *sql.DB
	tx *sql.Tx
}

type SQLExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Executor keeps reads performed by participating services on the write transaction.
func Executor(ctx context.Context, db *sql.DB) SQLExecutor {
	if current, ok := ctx.Value(transactionKey{}).(transactionContext); ok && current.db == db {
		return current.tx
	}
	return db
}

// BeginTransaction borrows an enclosing transaction without allowing the service
// to commit or roll it back independently of its caller's receipt and audit work.
func BeginTransaction(ctx context.Context, db *sql.DB, options *sql.TxOptions) (*sql.Tx, func() error, func() error, error) {
	if current, ok := ctx.Value(transactionKey{}).(transactionContext); ok {
		if current.db != db {
			return nil, nil, nil, errors.New("cannot join a transaction on another database")
		}
		return current.tx, func() error { return nil }, func() error { return nil }, nil
	}
	tx, err := db.BeginTx(ctx, options)
	if err != nil {
		return nil, nil, nil, err
	}
	return tx, tx.Commit, tx.Rollback, nil
}

func WithTransaction(ctx context.Context, db *sql.DB, run func(context.Context, *sql.Tx) error) error {
	if current, ok := ctx.Value(transactionKey{}).(transactionContext); ok {
		if current.db != db {
			return errors.New("cannot join a transaction on another database")
		}
		return run(ctx, current.tx)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := run(context.WithValue(ctx, transactionKey{}, transactionContext{db: db, tx: tx}), tx); err != nil {
		return err
	}
	return tx.Commit()
}
