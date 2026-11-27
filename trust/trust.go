package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

type Status int

const (
	Unknown Status = iota
	Changed
	Trusted
)

type Entry struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Content string `json:"content"`
}

type Store struct {
	path    string
	entries map[string]Entry
}

func Hash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func Load(path string) (*Store, error) {
	s := &Store{path: path, entries: map[string]Entry{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return nil, err
	}
	var file struct {
		Entries []Entry `json:"entries"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, &fs.PathError{Op: "parse", Path: path, Err: err}
	}
	for _, e := range file.Entries {
		s.entries[e.Path] = e
	}
	return s, nil
}

func (s *Store) Check(path string, content []byte) (Status, string) {
	e, ok := s.entries[path]
	if !ok {
		return Unknown, ""
	}
	if e.SHA256 == Hash(content) {
		return Trusted, e.Content
	}
	return Changed, e.Content
}

func (s *Store) Approve(path string, content []byte) {
	s.entries[path] = Entry{Path: path, SHA256: Hash(content), Content: string(content)}
}

func (s *Store) Remove(path string) bool {
	_, ok := s.entries[path]
	delete(s.entries, path)
	return ok
}

func (s *Store) Save() error {
	var file struct {
		Entries []Entry `json:"entries"`
	}
	for _, e := range s.entries {
		file.Entries = append(file.Entries, e)
	}
	sort.Slice(file.Entries, func(i, j int) bool { return file.Entries[i].Path < file.Entries[j].Path })
	data, err := json.MarshalIndent(&file, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".trusted-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}
