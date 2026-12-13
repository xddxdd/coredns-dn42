package dn42

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Limits bound a single query even when the externally maintained tree is corrupt.
const (
	maxObject = 64 << 10
	maxFiles  = 100000
)

type object map[string][]string

type reader struct {
	root  *os.Root
	ctx   context.Context
	files int
}

func (r *reader) read(kind, name string, fields ...string) (object, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return nil, fmt.Errorf("invalid object path")
	}
	r.files++
	if r.files > maxFiles {
		return nil, fmt.Errorf("query file budget exceeded")
	}
	path := "data/" + kind + "/" + name
	info, err := r.root.Stat(path)
	if os.IsNotExist(err) {
		parent, e := r.root.Stat("data/" + kind)
		if e != nil {
			return nil, e
		}
		if !parent.IsDir() {
			return nil, fmt.Errorf("registry object directory required")
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxObject {
		return nil, fmt.Errorf("invalid object %s", path)
	}
	f, err := r.root.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(io.LimitReader(f, maxObject+1))
	s.Buffer(make([]byte, 4096), maxObject+1)
	obj := object{}
	size := 0
	last := ""
	var value strings.Builder
	flush := func() {
		if last != "" {
			obj[last] = append(obj[last], value.String())
		}
		value.Reset()
	}
	for s.Scan() {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		line := s.Text()
		size += len(line) + 1
		if size > maxObject {
			return nil, fmt.Errorf("oversized object %s", path)
		}
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' || line[0] == '+' {
			if last != "" {
				value.WriteByte(' ')
				value.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "+")))
			}
			continue
		}
		flush()
		last = ""
		key, text, ok := strings.Cut(line, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		if len(fields) > 0 {
			wanted := false
			for _, field := range fields {
				if key == field || !ok && strings.HasPrefix(key, field+" ") {
					wanted = true
				}
			}
			if !wanted {
				continue
			}
		}
		if !ok {
			return nil, fmt.Errorf("malformed field in %s", path)
		}
		text = strings.TrimSpace(text)
		switch key {
		case "domain", "cidr", "aut-num", "route", "route6", "origin", "nserver", "ds-rdata", "telephony", "source", "descr":
			if text == "" {
				if len(fields) > 0 {
					continue
				}
				return nil, fmt.Errorf("empty %s in %s", key, path)
			}
			last = key
			value.WriteString(text)
		}
	}
	flush()
	if err = s.Err(); err != nil {
		return nil, err
	}
	return obj, nil
}

func (r *reader) scan(kind string, visit func(string) error) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	f, err := r.root.Open("data/" + kind)
	if err != nil {
		return err
	}
	defer f.Close()
	n := 0
	for {
		if err = r.ctx.Err(); err != nil {
			return err
		}
		entries, e := f.ReadDir(64)
		for _, entry := range entries {
			n++
			if n > maxFiles {
				return fmt.Errorf("query directory budget exceeded")
			}
			if err = r.ctx.Err(); err != nil {
				return err
			}
			if err = visit(entry.Name()); err != nil {
				return err
			}
		}
		if errors.Is(e, io.EOF) {
			return nil
		}
		if e != nil {
			return e
		}
	}
}
func (o object) scalar(key, def string) (string, error) {
	vs := o[key]
	if len(vs) == 0 {
		return def, nil
	}
	for _, v := range vs[1:] {
		if v != vs[0] {
			return "", fmt.Errorf("conflicting %s", key)
		}
	}
	return vs[0], nil
}
