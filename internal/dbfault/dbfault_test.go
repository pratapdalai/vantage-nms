package dbfault

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestTheStatementIsLostOrOnlyItsAnswer(t *testing.T) {
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	direct, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close(ctx)
	if _, err := direct.Exec(ctx, `CREATE TABLE IF NOT EXISTS dbfault_test (n int); TRUNCATE dbfault_test`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = direct.Exec(ctx, `DROP TABLE dbfault_test`) }()
	stored := func() (n int) {
		if err := direct.QueryRow(ctx, `SELECT count(*) FROM dbfault_test`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	p, through, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	insert := func(tx bool) error {
		c, err := pgx.Connect(ctx, through)
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		const sql = `INSERT INTO dbfault_test VALUES ($1)`
		if !tx {
			_, err = c.Exec(ctx, sql, 1)
			return err
		}
		return pgx.BeginFunc(ctx, c, func(t pgx.Tx) error {
			_, err := t.Exec(ctx, sql, 1)
			return err
		})
	}
	expect := func(what string, tx, fails bool, want int) {
		t.Helper()
		if err := insert(tx); (err != nil) != fails {
			t.Errorf("%s: %v", what, err)
		}
		if n := stored(); n != want {
			t.Errorf("%s: %d rows, want %d", what, n, want)
		}
	}
	expect("nothing wrong", false, false, 1)
	p.Fail("INTO dbfault_test", 1)
	expect("lost on the way there", false, true, 1)
	expect("only once", true, false, 2)
	p.LoseAnswer("INTO dbfault_test", nil)
	expect("lost on the way back", false, true, 3)
	p.LoseAnswer("INTO dbfault_test", nil)
	expect("lost after the commit", true, true, 4)
	p.Down(true)
	expect("away", false, true, 4)
	p.Down(false)
	expect("back", true, false, 5)
}
