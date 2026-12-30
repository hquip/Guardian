package offline

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
)

const maxEvidenceEntries = 100000

type evidenceEntry struct {
	open  func() (io.ReadCloser, error)
	size  int64
	mtime time.Time
}

type evidenceArchive struct {
	entries map[string]evidenceEntry
	closers []io.Closer
	issues  dumpProblems
}

func (a *evidenceArchive) close() {
	for i := len(a.closers) - 1; i >= 0; i-- {
		a.closers[i].Close()
	}
}

func validEvidencePath(name string) bool {
	return name != "." && fs.ValidPath(name) && !strings.ContainsAny(name, "\\\x00\r\n")
}

func (a *evidenceArchive) add(name string, entry evidenceEntry) {
	if !validEvidencePath(name) {
		a.issues.add(fmt.Errorf("invalid evidence entry name %q", name))
	} else if _, found := a.entries[name]; found {
		a.issues.add(fmt.Errorf("duplicate evidence entry %q", name))
	} else {
		a.entries[name] = entry
	}
}

func openEvidenceArchive(path string) (*evidenceArchive, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	a := &evidenceArchive{entries: make(map[string]evidenceEntry)}
	name := strings.ToLower(path)
	switch {
	case info.IsDir():
		err = a.readDirectory(path)
	case !info.Mode().IsRegular():
		err = errors.New("not a regular evidence archive or directory")
	case strings.HasSuffix(name, ".zip"):
		err = a.readZip(path)
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"):
		err = a.readTarball(path)
	default:
		err = errors.New("unsupported evidence archive extension")
	}
	if err != nil {
		a.issues.add(err)
	}
	return a, a.issues.err()
}

func (a *evidenceArchive) readDirectory(path string) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	a.closers = append(a.closers, root)
	count := 0
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		count++
		if count > maxEvidenceEntries {
			return errors.New("evidence directory entry limit reached")
		}
		if err != nil {
			a.issues.add(fmt.Errorf("%q: %w", name, err))
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			a.issues.add(fmt.Errorf("%q: %w", name, err))
		} else if !info.Mode().IsRegular() || info.Size() > maxEvidenceBytes {
			a.issues.add(fmt.Errorf("nonregular or oversized evidence entry: %q", name))
		} else {
			a.add(name, evidenceEntry{func() (io.ReadCloser, error) {
				f, err := root.Open(name)
				if err != nil {
					return nil, err
				}
				st, err := f.Stat()
				if err != nil || !st.Mode().IsRegular() || !os.SameFile(info, st) {
					f.Close()
					return nil, fmt.Errorf("evidence entry %q changed after enumeration", name)
				}
				return f, nil
			}, info.Size(), info.ModTime()})
		}
		return nil
	})
}

func (a *evidenceArchive) readZip(path string) error {
	z, err := zip.OpenReader(path)
	if err != nil {
		if z != nil {
			z.Close()
		}
		return err
	}
	a.closers = append(a.closers, z)
	var total uint64
	for i, f := range z.File {
		if i >= maxEvidenceEntries {
			return errors.New("evidence ZIP entry limit reached")
		}
		if f.FileInfo().IsDir() {
			if !validEvidencePath(strings.TrimSuffix(f.Name, "/")) {
				a.issues.add(fmt.Errorf("invalid evidence directory name %q", f.Name))
			}
			continue
		}
		if !f.Mode().IsRegular() || f.UncompressedSize64 > maxEvidenceBytes-total {
			a.issues.add(fmt.Errorf("nonregular or oversized ZIP entry %q", f.Name))
			continue
		}
		total += f.UncompressedSize64
		a.add(f.Name, evidenceEntry{f.Open, int64(f.UncompressedSize64), f.Modified})
	}
	return nil
}

const maxEvidenceBytes = 4 << 30

func (a *evidenceArchive) readTarball(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	spool, err := os.CreateTemp("", "guardian-offline-evidence-*")
	if err != nil {
		return err
	}
	a.closers = append(a.closers, removeEvidenceSpool{spool})
	stream := &evidenceTarStream{Reader: gz}
	tr := tar.NewReader(stream)
	var offset int64
	for i := 0; ; i++ {
		before := stream.bytes
		h, err := tr.Next()
		if err == io.EOF {
			padding := -before & 511
			if stream.bytes-before < padding+1024 {
				return errors.New("truncated evidence TAR end marker")
			}
			return checkEvidenceTarTrailer(gz)
		}
		if err != nil {
			return fmt.Errorf("read evidence TAR: %w", err)
		}
		if i >= maxEvidenceEntries || h.Size < 0 || h.Size > maxEvidenceBytes-offset {
			return errors.New("evidence TAR entry or uncompressed size limit reached")
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if !validEvidencePath(strings.TrimSuffix(h.Name, "/")) {
				a.issues.add(fmt.Errorf("invalid evidence directory name %q", h.Name))
			}
		case tar.TypeReg:
			start := offset
			n, err := io.CopyN(spool, tr, h.Size)
			offset += n
			if err != nil {
				return fmt.Errorf("read TAR entry %q: %w", h.Name, err)
			}
			a.add(h.Name, evidenceEntry{func() (io.ReadCloser, error) {
				return io.NopCloser(io.NewSectionReader(spool, start, n)), nil
			}, n, h.ModTime})
		default:
			a.issues.add(fmt.Errorf("unsupported TAR entry type for %q", h.Name))
			if h.Size != 0 {
				return errors.New("unsupported TAR entry with data")
			}
		}
	}
}

type evidenceTarStream struct {
	io.Reader
	bytes int64
}

func (r *evidenceTarStream) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.bytes += int64(n)
	return n, err
}

func checkEvidenceTarTrailer(gz *gzip.Reader) error {
	const maxTrailer = 1 << 20
	b, err := io.ReadAll(io.LimitReader(gz, maxTrailer+1))
	if err != nil {
		return fmt.Errorf("read evidence gzip trailer: %w", err)
	}
	if len(b) > maxTrailer || !allZero(b) {
		return errors.New("unexpected data after evidence TAR end")
	}
	return nil
}

type removeEvidenceSpool struct{ *os.File }

func (f removeEvidenceSpool) Close() error {
	return errors.Join(f.File.Close(), os.Remove(f.Name()))
}
