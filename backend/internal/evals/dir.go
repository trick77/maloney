package evals

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Dir is an instance's directory of result files: `maloney evals` writes one
// per run, the service in its own process reads them. The names are those of
// results/, so a file moves there as it is.
type Dir struct {
	path string

	mu sync.Mutex
	// parsed is what the files held at the last read, by name: parsing is the
	// slow part of a read.
	parsed map[string]parsedFile
}

type parsedFile struct {
	raw []byte
	run StoredRun
	err error
}

// NewDir is the directory at path, which need not exist yet.
func NewDir(path string) *Dir { return &Dir{path: path} }

// maxFileBytes bounds a result file, far above the largest: a whole padded run
// has a quarter of a megabyte.
const maxFileBytes = 16 << 20

// Unreadable is a file of a Dir that is no run, and why.
type Unreadable struct{ Name, Reason string }

// Recorded are the runs an instance can show.
type Recorded struct {
	// Runs are the shipped and the Local ones, newest first.
	Runs []StoredRun
	// Unreadable are by name.
	Unreadable []Unreadable
	// Copies counts the Dir's files that also ship with the binary, byte for
	// byte: Runs has them once, as shipped.
	Copies int
}

// shipped are the embedded runs, never changed.
var shipped = sync.OnceValues(StoredRuns)

// Recorded are the shipped runs and those of the directory as it is now. Every
// file is read each time and only its parsed form kept, for as long as the file
// has the same bytes: no sign of a change can be missed, and what is kept is
// never more than what is there. A nil Dir has no runs. The error is a broken
// build's; what is wrong with the directory is in Unreadable.
func (d *Dir) Recorded() (Recorded, error) {
	embedded, err := shipped()
	if err != nil {
		return Recorded{}, err
	}
	out := Recorded{Runs: slices.Clone(embedded)}
	if d == nil {
		return out, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	before := d.parsed
	d.parsed = map[string]parsedFile{}
	ents, err := os.ReadDir(d.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		out.Unreadable = append(out.Unreadable, Unreadable{Name: filepath.Base(d.path) + "/", Reason: bare(err).Error()})
	}
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := readFile(filepath.Join(d.path, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed since the listing
		}
		if err != nil {
			out.Unreadable = append(out.Unreadable, Unreadable{Name: name, Reason: bare(err).Error()})
			continue
		}
		if slices.ContainsFunc(embedded, func(r StoredRun) bool { return bytes.Equal(r.Raw, raw) }) {
			out.Copies++
			continue
		}
		f, known := before[name]
		if !known || !bytes.Equal(f.raw, raw) {
			f = parsedFile{raw: raw}
			f.run, f.err = loadLocal(name, raw)
		}
		d.parsed[name] = f
		if f.err != nil {
			out.Unreadable = append(out.Unreadable, Unreadable{Name: name, Reason: f.err.Error()})
			continue
		}
		out.Runs = append(out.Runs, f.run)
	}
	slices.SortFunc(out.Runs, newestFirst)
	return out, nil
}

// loadLocal is loadRun for a file of a Dir. Its ID is of its name alone, so no
// other run changes it, and starts as no shipped run's does.
func loadLocal(name string, raw []byte) (StoredRun, error) {
	run, err := loadRun(name, raw)
	if err != nil {
		return StoredRun{}, err
	}
	run.Local, run.ID = true, "instance-"+strings.TrimSuffix(name, ".json")
	return run, run.consistent()
}

// readFile reads a regular file: opening a pipe would hang, and a link could
// lead out of the directory.
func readFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path) //nolint:gosec // G304: a listed file of the instance's own directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err == nil && len(raw) > maxFileBytes {
		err = fmt.Errorf("over %d MB", maxFileBytes>>20)
	}
	return raw, err
}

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
