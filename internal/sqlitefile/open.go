package sqlitefile

import (
	"database/sql"
	"database/sql/driver"
	"net/url"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Open treats path as a filesystem name even if it contains SQLite URI delimiters.
func Open(path, rawQuery string) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	uriPath := filepath.ToSlash(absolute)
	if filepath.VolumeName(absolute) != "" {
		uriPath = "/" + uriPath
	}
	uri := (&url.URL{Scheme: "file", Path: uriPath, RawQuery: rawQuery}).String()
	return sql.Open("sqlite", uri)
}

const ReadOnlyQuery = "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)"

// CommitOnConn discards the dedicated SQLite connection if COMMIT fails. SQLite
// may leave the transaction active even though database/sql marks the Tx done.
func CommitOnConn(conn *sql.Conn, tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return err
	}
	return nil
}
