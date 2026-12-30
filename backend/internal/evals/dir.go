package evals

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Dir is an instance's directory of result files: `maloney evals` writes one
// per run, the service in its own process reads them. The names are those of
// results/, so a file moves there as it is.
type Dir struct {
	path string
}

// NewDir is the directory at path, which need not exist yet.
func NewDir(path string) *Dir { return &Dir{path: path} }

// Prepare makes the directory and proves that a file can be written there:
// asked before a run, whose calls cost money.
func (d *Dir) Prepare() error {
	if err := os.MkdirAll(d.path, 0o750); err != nil {
		return bare(err)
	}
	f, err := os.CreateTemp(d.path, ".probe-*.tmp")
	if err != nil {
		return bare(err)
	}
	return bare(errors.Join(f.Close(), os.Remove(f.Name())))
}

// Write stores r as a run of day and returns the file's name. The number is the
// one after the day's highest for the model and effort, here and in results.
func (d *Dir) Write(r Report, day time.Time) (string, error) {
	blob, err := r.JSON()
	if err != nil {
		return "", err
	}
	base := day.Format(time.DateOnly) + "-" + fileSafe(r.Model) + "-" + fileSafe(r.Effort)
	last, err := d.lastNumber(base)
	if err != nil {
		return "", bare(err)
	}
	for n := last + 1; ; n++ {
		name := base + ".json"
		if n > 1 {
			name = base + "-" + strconv.Itoa(n) + ".json"
		}
		if placed, err := d.place(name, blob); placed || err != nil {
			return name, bare(err)
		}
	}
}

// lastNumber is the highest number a file named base has, 0 for none.
func (d *Dir) lastNumber(base string) (int, error) {
	here, err := os.ReadDir(d.path)
	if err != nil {
		return 0, err
	}
	shipped, err := resultsFS.ReadDir("results")
	if err != nil {
		return 0, err
	}
	last := 0
	for _, e := range append(here, shipped...) {
		rest, ok := strings.CutPrefix(e.Name(), base)
		if !ok {
			continue
		}
		if rest == ".json" {
			last = max(last, 1)
			continue
		}
		number, isFile := strings.CutSuffix(rest, ".json")
		number, dashed := strings.CutPrefix(number, "-")
		if n, err := strconv.Atoi(number); isFile && dashed && err == nil {
			last = max(last, n)
		}
	}
	return last, nil
}

// place writes blob under name in one step, so that a reader sees the whole
// file or none; false when the name is taken. The temp file is the claim on it:
// two runs that end together never share one, and a rename would overwrite.
func (d *Dir) place(name string, blob []byte) (bool, error) {
	path, tmp := filepath.Join(d.path, name), filepath.Join(d.path, "."+name+".tmp")
	// 0640: the data dir is its owner's (uid 65532), a pod's volume its group's.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640) //nolint:gosec // G302, G304: no secret in it; a name fileSafe made
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = f.Write(blob)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		if _, err = os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			if err = os.Rename(tmp, path); err == nil {
				return true, nil
			}
		}
	}
	return false, errors.Join(err, os.Remove(tmp))
}

// bare is a file error without its path: the data dir is the operator's, and
// both the page and the command's output leave it out.
func bare(err error) error {
	var path *fs.PathError
	var link *os.LinkError
	switch {
	case errors.As(err, &path):
		return fmt.Errorf("%s: %w", path.Op, path.Err)
	case errors.As(err, &link):
		return fmt.Errorf("%s: %w", link.Op, link.Err)
	}
	return err
}
