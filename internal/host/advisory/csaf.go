package advisory

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	redHatVEXURL = "https://security.access.redhat.com/data/csaf/v2/vex/"
	// The archive holds every CVE Red Hat has judged: about 500 MB, 29 GB unpacked.
	maxVEXArchive  = 2 << 30
	maxVEXExpanded = 128 << 30
	maxVEXDocument = 1 << 30
	maxZstdWindow  = 128 << 20
)

var vexArchive = regexp.MustCompile(`^csaf_vex_\d{4}-\d{2}-\d{2}\.tar\.zst$`)

// redHatVEX reads what Red Hat lists as affecting a release with no fix from its CSAF
// VEX archive, which is what it publishes for releases without an OVAL file.
func (f *Fetcher) redHatVEX(ctx context.Context, major string, emit func(Record)) error {
	var name, want string
	if err := f.reading(ctx, redHatVEXURL+"archive_latest.txt", func(r io.Reader) error {
		raw, err := io.ReadAll(io.LimitReader(r, 256))
		name = strings.TrimSpace(string(raw))
		if err == nil && !vexArchive.MatchString(name) {
			err = fmt.Errorf("unexpected archive name %q", name)
		}
		return err
	}); err != nil {
		return err
	}
	// The digest comes over the same channel: it finds a damaged download, and is not
	// a signature.
	if err := f.reading(ctx, redHatVEXURL+name+".sha256", func(r io.Reader) error {
		raw, err := io.ReadAll(io.LimitReader(r, 256))
		want, _, _ = strings.Cut(string(raw), " ")
		return err
	}); err != nil {
		return err
	}
	url := redHatVEXURL + name
	file, err := f.download(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	defer f.release(file)
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return err
	}
	if got := hex.EncodeToString(digest.Sum(nil)); got != strings.TrimSpace(want) {
		return fmt.Errorf("%s: the download does not match the published digest", url)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := readVEXArchive(ctx, file, major, emit); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	return nil
}

func readVEXArchive(ctx context.Context, r io.Reader, major string, emit func(Record)) error {
	zr, err := zstd.NewReader(r, zstd.WithDecoderMaxWindow(maxZstdWindow), zstd.WithDecoderLowmem(true))
	if err != nil {
		return err
	}
	defer zr.Close()
	archive := tar.NewReader(bounded(zr, maxVEXExpanded))
	product := "red_hat_enterprise_linux_" + major + ":"
	buffer := bufio.NewReaderSize(nil, 256<<10)
	documents := 0
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || !strings.HasSuffix(header.Name, ".json") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if header.Size > maxVEXDocument {
			return fmt.Errorf("%s: %w", header.Name, errTooLarge)
		}
		buffer.Reset(archive)
		if err := readVEX(skim{buffer}, product, emit); err != nil {
			return fmt.Errorf("%s: %w", header.Name, err)
		}
		documents++
	}
	if documents == 0 {
		return errors.New("the archive holds no document")
	}
	return nil
}

// statement is what one vulnerability of a VEX document says about a release.
type statement struct {
	cve                     string
	affected, investigating []string
	// state, impact and score are by product identifier.
	state, impact map[string]string
	score         map[string]Record
}

// readVEX emits a record for every package of the release a document says is affected
// without a fix, or is still looking into.
func readVEX(s skim, product string, emit func(Record)) error {
	severity := ""
	var statements []*statement
	err := s.object(func(name string) error {
		switch name {
		case "document":
			return s.object(func(name string) error {
				if name != "aggregate_severity" {
					return s.skip()
				}
				return s.object(func(name string) error {
					if name != "text" {
						return s.skip()
					}
					text, err := s.text()
					severity = severityName(text)
					return err
				})
			})
		case "vulnerabilities":
			return s.array(func() error {
				v := &statement{state: map[string]string{}, impact: map[string]string{}, score: map[string]Record{}}
				statements = append(statements, v)
				return v.read(s, product)
			})
		}
		return s.skip()
	})
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, v := range statements {
		if !strings.HasPrefix(v.cve, "CVE-") {
			continue
		}
		add := func(ids []string, status string) {
			for _, id := range ids {
				component := strings.TrimPrefix(id, product)
				key := component
				// A module component is written module:stream/package.
				if module, name, ok := strings.Cut(component, "/"); ok {
					_, stream, _ := strings.Cut(module, ":")
					key = ModuleKey(name, stream)
				}
				// A source package is named with the suffix of its archive.
				if source, ok := strings.CutSuffix(key, ".src"); ok {
					key = SourceKey(source)
				}
				if key == "" || kernelExtra(key) || seen[v.cve+" "+key] {
					continue
				}
				seen[v.cve+" "+key] = true
				rec := v.score[id]
				rec.Package, rec.ID, rec.Status, rec.Note = key, v.cve, status, v.state[id]
				if rec.Severity = v.impact[id]; rec.Severity == "" {
					rec.Severity = severity
				}
				emit(rec)
			}
		}
		add(v.affected, Open)
		add(v.investigating, Investigating)
	}
	return nil
}

// states are the reasons Red Hat gives for having no fix.
var states = map[string]string{
	"Will not fix":         "Red Hat will not fix it",
	"Fix deferred":         "Red Hat has deferred the fix",
	"Out of support scope": "outside the scope of support",
}

// ids reads a list of product identifiers, keeping those of the release.
func ids(s skim, product string) ([]string, error) {
	var out []string
	err := s.array(func() error {
		id, err := s.text()
		if strings.HasPrefix(id, product) {
			out = append(out, id)
		}
		return err
	})
	return out, err
}

func (v *statement) read(s skim, product string) error {
	return s.object(func(name string) error {
		var err error
		switch name {
		case "cve":
			v.cve, err = s.text()
		case "product_status":
			err = s.object(func(name string) error {
				var err error
				switch name {
				case "known_affected":
					v.affected, err = ids(s, product)
				case "under_investigation":
					v.investigating, err = ids(s, product)
				default:
					err = s.skip()
				}
				return err
			})
		case "remediations", "threats":
			err = s.array(func() error {
				var category, details string
				var products []string
				err := s.object(func(name string) error {
					var err error
					switch name {
					case "category":
						category, err = s.text()
					case "details":
						details, err = s.text()
					case "product_ids":
						products, err = ids(s, product)
					default:
						err = s.skip()
					}
					return err
				})
				for _, id := range products {
					switch {
					case category == "impact":
						v.impact[id] = severityName(details)
					case category == "none_available" || category == "no_fix_planned":
						if state := states[details]; state != "" {
							v.state[id] = state
						}
					}
				}
				return err
			})
		case "scores":
			err = s.array(func() error { return v.readScore(s, product) })
		default:
			err = s.skip()
		}
		return err
	})
}

func (v *statement) readScore(s skim, product string) error {
	var rating Record
	var products []string
	err := s.object(func(name string) error {
		var err error
		switch name {
		case "cvss_v3":
			err = s.object(func(name string) error {
				var err error
				switch name {
				case "baseScore":
					var number string
					number, err = s.scalar()
					rating.CVSS, _ = strconv.ParseFloat(number, 64)
				case "vectorString":
					rating.Vector, err = s.text()
				default:
					err = s.skip()
				}
				return err
			})
		case "products":
			products, err = ids(s, product)
		default:
			err = s.skip()
		}
		return err
	})
	for _, id := range slices.Compact(products) {
		v.score[id] = rating
	}
	return err
}
