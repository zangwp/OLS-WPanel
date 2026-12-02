package sqlitefile

import (
	"database/sql"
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
