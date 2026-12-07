// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
// Package keystore is a development-only, single-directory LMS signer.
// Durable reservations are never reclaimed. Complete rollback or a copied
// seed/directory cannot be detected without independent monotonic storage.
package keystore

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"

	"github.com/femtech-web/pq-verify/signer/internal/hbs"
)

var (
	ErrLocked    = errors.New("keystore is in use by another process")
	ErrNoState   = errors.New("signing state missing: retire and rotate this development key; automatic restoration is unsafe")
	ErrExhausted = errors.New("no leaves available for this action: rotate the key")
	ErrExists    = errors.New("keystore already exists")
	ErrForeign   = errors.New("state or journal belongs to another key")
	ErrClosed    = errors.New("keystore handle is closed")
)

var recordName = regexp.MustCompile(`^[0-9]{10}\.json(\.tmp)?$`)

type Stage int

const (
	AfterReserve Stage = iota + 1
	AfterSign
	AfterPersist
)

type Config struct {
	Params       hbs.Params `json:"params"`
	ReservedTail uint32     `json:"reservedTail"`
}

type keyFile struct {
	Config
	ID   string `json:"id"`
	Seed string `json:"seed"`
}

type stateFile struct {
	Next     uint32 `json:"next"`
	Released uint32 `json:"released"`
	Key      string `json:"key"`
}

type record struct {
	Leaf      uint32 `json:"leaf"`
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
	Key       string `json:"key"`
}

type Keystore struct {
	mu            sync.Mutex
	dir           string
	lock          *os.File
	key           keyFile
	id            [hbs.IDLen]byte
	seed          []byte
	h             uint32
	crash         func(Stage) error
	publicKeyOnce sync.Once
	publicKey     []byte
	publicKeyErr  error
	// A closed handle no longer holds the directory lock, so it must never sign.
	closed bool
}

func validateConfig(cfg Config) (uint32, error) {
	h, err := cfg.Params.Height()
	if err != nil {
		return 0, err
	}
	// Full-tree key reconstruction makes larger trees inappropriate for
	// this development signer. The verification library has a wider remit.
	if h > 10 {
		return 0, errors.New("development signer supports tree heights up to 10")
	}
	if cfg.ReservedTail >= uint32(1)<<h {
		return 0, errors.New("reservedTail must be smaller than capacity")
	}
	return h, nil
}

func Create(dir string, cfg Config) error {
	if _, err := validateConfig(cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "journal"), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ErrLocked
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if _, err := os.Stat(filepath.Join(dir, "key.json")); err == nil {
		return ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	id, seed := make([]byte, hbs.IDLen), make([]byte, hbs.SeedLen)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	k := keyFile{Config: cfg, ID: hex.EncodeToString(id), Seed: hex.EncodeToString(seed)}
	if err := writeDurable(filepath.Join(dir, "key.json"), k); err != nil {
		return err
	}
	return writeDurable(filepath.Join(dir, "state.json"), stateFile{Key: k.ID})
}

func Open(dir string) (*Keystore, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, ErrLocked
	}
	ks := &Keystore{dir: dir, lock: lock, crash: func(Stage) error { return nil }}
	fail := func(err error) (*Keystore, error) { ks.Close(); return nil, err }
	if err := readJSON(filepath.Join(dir, "key.json"), &ks.key); err != nil {
		return fail(err)
	}
	id, err := hex.DecodeString(ks.key.ID)
	if err != nil || len(id) != hbs.IDLen {
		return fail(errors.New("corrupt key identifier"))
	}
	copy(ks.id[:], id)
	ks.seed, err = hex.DecodeString(ks.key.Seed)
	if err != nil || len(ks.seed) != hbs.SeedLen {
		return fail(errors.New("corrupt key seed"))
	}
	ks.h, err = validateConfig(ks.key.Config)
	if err != nil {
		return fail(err)
	}
	return ks, nil
}

func (ks *Keystore) Close() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.closed {
		return nil
	}
	ks.closed = true
	syscall.Flock(int(ks.lock.Fd()), syscall.LOCK_UN)
	return ks.lock.Close()
}

// InjectCrash is a test hook; never call concurrently with signing.
func (ks *Keystore) InjectCrash(stage Stage) {
	ks.crash = func(s Stage) error {
		if s == stage {
			return fmt.Errorf("injected crash at stage %d", s)
		}
		return nil
	}
}

func (ks *Keystore) PublicKey() ([]byte, error) {
	ks.publicKeyOnce.Do(func() {
		ks.publicKey, ks.publicKeyErr = hbs.PublicKey(ks.key.Params, ks.id, ks.seed)
	})
	// Do not let callers mutate the key used to validate persisted signatures.
	return append([]byte(nil), ks.publicKey...), ks.publicKeyErr
}
func (ks *Keystore) Config() Config   { return ks.key.Config }
func (ks *Keystore) Capacity() uint32 { return uint32(1) << ks.h }
func (ks *Keystore) Fingerprint() string {
	pub, err := ks.PublicKey()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func (ks *Keystore) state() (stateFile, error) {
	var st stateFile
	if err := readJSON(filepath.Join(ks.dir, "state.json"), &st); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, ErrNoState
		}
		return st, err
	}
	if st.Key != ks.key.ID {
		return st, ErrForeign
	}
	if st.Next > ks.Capacity() || st.Released > st.Next {
		return st, errors.New("invalid signing state bounds")
	}
	return st, nil
}

func (ks *Keystore) writeState(st stateFile) error {
	st.Key = ks.key.ID
	return writeDurable(filepath.Join(ks.dir, "state.json"), st)
}

// Next includes the journal high-water mark, so a stale state file cannot
// advertise leaves whose signatures are already on disk as unused.
func (ks *Keystore) Next() (uint32, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.closed {
		return 0, ErrClosed
	}
	st, err := ks.state()
	if err != nil {
		return 0, err
	}
	recs, err := ks.Journal()
	if err != nil {
		return 0, err
	}
	q := max(st.Next, st.Released)
	for _, r := range recs {
		q = max(q, r.Leaf+1)
	}
	return q, nil
}

// Sign signs the raw 32 digest bytes. rotation allows the reserved tail;
// this is an operational switch and does not inspect or authorize the digest.
// It has no blockchain dependency and never rewinds local state.
func (ks *Keystore) Sign(digest [32]byte, rotation bool) (sig []byte, leaf uint32, err error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.closed {
		return nil, 0, ErrClosed
	}
	st, err := ks.state()
	if err != nil {
		return nil, 0, err
	}
	recs, err := ks.Journal()
	if err != nil {
		return nil, 0, err
	}
	digestHex := hex.EncodeToString(digest[:])
	q := max(st.Next, st.Released)
	for i := len(recs) - 1; i >= 0; i-- {
		r := recs[i]
		q = max(q, r.Leaf+1)
		if r.Digest == digestHex {
			sig, err := hex.DecodeString(r.Signature)
			if err != nil {
				return nil, 0, err
			}
			pub, err := ks.PublicKey()
			if err != nil {
				return nil, 0, err
			}
			if !hbs.Verify(pub, digest[:], sig) {
				return nil, 0, errors.New("cached signature failed verification")
			}
			return sig, r.Leaf, nil
		}
	}
	limit := ks.Capacity() - ks.key.ReservedTail
	if rotation {
		limit = ks.Capacity()
	}
	if q >= limit {
		return nil, 0, ErrExhausted
	}
	if err := ks.writeState(stateFile{Next: q + 1, Released: st.Released}); err != nil {
		return nil, 0, err
	}
	if err := ks.crash(AfterReserve); err != nil {
		return nil, 0, err
	}
	sig, err = hbs.SignAt(ks.key.Params, ks.id, ks.seed, q, digest[:])
	if err != nil {
		return nil, 0, err
	}
	if err := ks.crash(AfterSign); err != nil {
		return nil, 0, err
	}
	rec := record{Leaf: q, Digest: digestHex, Signature: hex.EncodeToString(sig), Key: ks.key.ID}
	if err := writeNew(ks.recordPath(q), rec); err != nil {
		return nil, 0, err
	}
	if err := ks.crash(AfterPersist); err != nil {
		return nil, 0, err
	}
	if err := ks.writeState(stateFile{Next: q + 1, Released: q + 1}); err != nil {
		return nil, 0, err
	}
	return sig, q, nil
}

// Journal accepts complete temp records left by a crash before rename.
// Torn temp records are ignored: the prior durable state still burns the leaf.
// Every complete record must verify, including records for unrelated digests;
// corruption must stop signing rather than silently passing as used capacity.
func (ks *Keystore) Journal() ([]record, error) {
	entries, err := os.ReadDir(filepath.Join(ks.dir, "journal"))
	if err != nil {
		return nil, err
	}
	var out []record
	var publicKey []byte
	seen := map[uint32]record{}
	for _, e := range entries {
		if !recordName.MatchString(e.Name()) {
			continue
		}
		var r record
		if err := readJSON(filepath.Join(ks.dir, "journal", e.Name()), &r); err != nil {
			if filepath.Ext(e.Name()) == ".tmp" {
				continue
			}
			return nil, fmt.Errorf("journal %s: %w", e.Name(), err)
		}
		if r.Key != ks.key.ID {
			return nil, ErrForeign
		}
		d, derr := hex.DecodeString(r.Digest)
		s, serr := hex.DecodeString(r.Signature)
		if r.Leaf >= ks.Capacity() || derr != nil || len(d) != 32 || serr != nil || len(s) < 4 || r.Signature == "" || binary.BigEndian.Uint32(s[:4]) != r.Leaf {
			return nil, errors.New("corrupt journal record")
		}
		if fmt.Sprintf("%010d.json", r.Leaf) != e.Name() && fmt.Sprintf("%010d.json.tmp", r.Leaf) != e.Name() {
			return nil, errors.New("journal leaf does not match filename")
		}
		if prev, ok := seen[r.Leaf]; ok && prev != r {
			return nil, errors.New("conflicting journal records for one leaf")
		}
		if publicKey == nil {
			publicKey, err = ks.PublicKey()
			if err != nil {
				return nil, err
			}
		}
		if !hbs.Verify(publicKey, d, s) {
			return nil, errors.New("journal signature does not match its digest and public key")
		}
		seen[r.Leaf] = r
		out = append(out, r)
	}
	return out, nil
}

func (ks *Keystore) recordPath(q uint32) string {
	return filepath.Join(ks.dir, "journal", fmt.Sprintf("%010d.json", q))
}
func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// writeNew durably creates path and fails if it already exists, so a journal
// record can never be silently replaced. The hard link is the atomic step.
func writeNew(path string, v any) error {
	tmp := path + ".tmp"
	if err := writeFileSync(tmp, v); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("journal record %s already exists: %w", filepath.Base(path), err)
		}
		return err
	}
	if err := os.Remove(tmp); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// Atomic replacement on the local filesystem: write, fsync, rename, fsync
// directory. Durability depends on the filesystem honoring these operations.
func writeDurable(path string, v any) error {
	tmp := path + ".tmp"
	if err := writeFileSync(tmp, v); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func writeFileSync(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
