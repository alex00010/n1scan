// Go client scenarios: pgx (native), pgx via database/sql, and lib/pq.
// Usage: go run . pgx|stdlib|pq n1|ok
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/lib/pq"
)

func main() {
	driver, mode := os.Args[1], os.Args[2]
	url := os.Getenv("DATABASE_URL")
	var authors, total int
	var err error
	switch driver {
	case "pgx":
		authors, total, err = runPgx(url, mode)
	case "stdlib":
		authors, total, err = runSQL("pgx", url, mode)
	case "pq":
		authors, total, err = runSQL("postgres", url, mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("RESULT %d %d\n", authors, total)
}

func runPgx(url, mode string) (int, int, error) {
	ctx := context.Background()
	c, err := pgx.Connect(ctx, url)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close(ctx)
	rows, err := c.Query(ctx, "SELECT id FROM authors ORDER BY id LIMIT 20")
	if err != nil {
		return 0, 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return 0, 0, err
	}
	total := 0
	if mode == "n1" {
		for _, id := range ids {
			var n int
			if err := c.QueryRow(ctx, "SELECT count(*) FROM (SELECT id, title FROM posts WHERE author_id = $1) p", id).Scan(&n); err != nil {
				return 0, 0, err
			}
			total += n
		}
	} else {
		if err := c.QueryRow(ctx, "SELECT count(*) FROM posts WHERE author_id = ANY($1)", ids).Scan(&total); err != nil {
			return 0, 0, err
		}
	}
	return len(ids), total, nil
}

func runSQL(driver, url, mode string) (int, int, error) {
	db, err := sql.Open(driver, url)
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(4)
	rows, err := db.Query("SELECT id FROM authors ORDER BY id LIMIT 20")
	if err != nil {
		return 0, 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	total := 0
	if mode == "n1" {
		for _, id := range ids {
			r, err := db.Query("SELECT id, title FROM posts WHERE author_id = $1", id)
			if err != nil {
				return 0, 0, err
			}
			for r.Next() {
				total++
			}
			r.Close()
		}
	} else {
		var arg any = ids
		if driver == "postgres" {
			arg = pq.Array(ids)
		}
		if err := db.QueryRow("SELECT count(*) FROM posts WHERE author_id = ANY($1)", arg).Scan(&total); err != nil {
			return 0, 0, err
		}
	}
	return len(ids), total, nil
}
