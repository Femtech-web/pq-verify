// SPDX-License-Identifier: MIT
package keystore

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/femtech-web/pq-verify/signer/internal/hbs"
)

type processResult struct {
	Leaf      uint32 `json:"leaf"`
	Signature string `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
}

// A separate copy of the test executable is an actual OS process, with its own
// memory and lock descriptor. It exits immediately at the chosen crash stage.
func TestSignerProcessHelper(t *testing.T) {
	if os.Getenv("PQ_VERIFY_SIGNER_TEST_HELPER") != "1" {
		return
	}
	var args []string
	for i, arg := range os.Args {
		if arg == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	if len(args) != 6 {
		os.Exit(90)
	}
	dir, label, mode, barrier, worker := args[0], args[1], args[2], args[3], args[4]
	if barrier != "" {
		if os.WriteFile(filepath.Join(barrier, "ready-"+worker), nil, 0o600) != nil {
			os.Exit(91)
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(barrier, "start")); err == nil {
				break
			}
			if time.Now().After(deadline) {
				os.Exit(92)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	var ks *Keystore
	var err error
	deadline := time.Now().Add(15 * time.Second)
	for {
		ks, err = Open(dir)
		if mode != "retry" || !errors.Is(err, ErrLocked) || time.Now().After(deadline) {
			break
		}
		time.Sleep(3 * time.Millisecond)
	}
	result := processResult{}
	if errors.Is(err, ErrLocked) {
		result.Error = "locked"
	} else if err != nil {
		result.Error = "open-failed"
	} else {
		if mode == "crash" {
			stage, _ := strconv.Atoi(args[5])
			ks.crash = func(s Stage) error {
				if int(s) == stage {
					os.Exit(73)
				}
				return nil
			}
		}
		sig, leaf, signErr := ks.Sign(digest(label), false)
		ks.Close()
		if errors.Is(signErr, ErrExhausted) {
			result.Error = "exhausted"
		} else if signErr != nil {
			result.Error = "sign-failed"
		} else {
			result.Leaf, result.Signature = leaf, hex.EncodeToString(sig)
		}
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(93)
	}
	os.Exit(0)
}

type childSigner struct {
	cmd    *exec.Cmd
	output bytes.Buffer
	stderr bytes.Buffer
	label  string
}

func startChildSigner(t *testing.T, dir, label, mode, barrier, worker string, stage Stage) *childSigner {
	t.Helper()
	child := &childSigner{label: label}
	child.cmd = exec.Command(os.Args[0], "-test.run=^TestSignerProcessHelper$", "--", dir, label, mode, barrier, worker, fmt.Sprint(stage))
	child.cmd.Env = append(os.Environ(), "PQ_VERIFY_SIGNER_TEST_HELPER=1")
	child.cmd.Stdout, child.cmd.Stderr = &child.output, &child.stderr
	if err := child.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return child
}

func runProcessContest(t *testing.T, cfg Config, next uint32, mode string) ([]processResult, []string, []byte) {
	t.Helper()
	dir, barrier := t.TempDir(), t.TempDir()
	if err := Create(dir, cfg); err != nil {
		t.Fatal(err)
	}
	ks, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ks.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.writeState(stateFile{Next: next}); err != nil {
		t.Fatal(err)
	}
	ks.Close()
	const workers = 8
	children := make([]*childSigner, workers)
	labels := make([]string, workers)
	for i := range children {
		labels[i] = fmt.Sprintf("process-%d", i)
		children[i] = startChildSigner(t, dir, labels[i], mode, barrier, fmt.Sprint(i), 0)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		ready := 0
		for i := range children {
			if _, err := os.Stat(filepath.Join(barrier, "ready-"+fmt.Sprint(i))); err == nil {
				ready++
			}
		}
		if ready == workers {
			break
		}
		if time.Now().After(deadline) {
			for _, child := range children {
				child.cmd.Process.Kill()
				child.cmd.Wait()
			}
			t.Fatal("child processes did not reach the start barrier")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err := os.WriteFile(filepath.Join(barrier, "start"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	results := make([]processResult, workers)
	for i, child := range children {
		if err := child.cmd.Wait(); err != nil {
			t.Fatalf("child %d: %v; %s", i, err, child.stderr.String())
		}
		if err := json.Unmarshal(child.output.Bytes(), &results[i]); err != nil {
			t.Fatalf("child %d did not produce public JSON output: %v", i, err)
		}
	}
	return results, labels, pub
}

func TestOSProcessesShareOneLockedIdentity(t *testing.T) {
	results, labels, pub := runProcessContest(t, testConfig, 0, "single")
	seen := map[uint32]bool{}
	for i, result := range results {
		if result.Error == "locked" {
			continue
		}
		if result.Error != "" {
			t.Fatalf("unexpected process result: %s", result.Error)
		}
		sig, err := hex.DecodeString(result.Signature)
		d := digest(labels[i])
		if err != nil || !hbs.Verify(pub, d[:], sig) || seen[result.Leaf] {
			t.Fatal("separate processes released an invalid signature or shared one leaf")
		}
		seen[result.Leaf] = true
	}
	if len(seen) == 0 {
		t.Fatal("no process signed; mutual exclusion test did no useful work")
	}
}

func TestOSProcessesCompeteForFinalCapacity(t *testing.T) {
	cfg := Config{Params: testConfig.Params, ReservedTail: 0}
	results, labels, pub := runProcessContest(t, cfg, 30, "retry")
	seen := map[uint32]bool{}
	exhausted := 0
	for i, result := range results {
		if result.Error == "exhausted" {
			exhausted++
			continue
		}
		if result.Error != "" {
			t.Fatalf("unexpected final-capacity process result: %s", result.Error)
		}
		sig, err := hex.DecodeString(result.Signature)
		d := digest(labels[i])
		if err != nil || !hbs.Verify(pub, d[:], sig) || seen[result.Leaf] {
			t.Fatal("final capacity was shared or an invalid signature was released")
		}
		seen[result.Leaf] = true
	}
	if len(seen) != 2 || !seen[30] || !seen[31] || exhausted != 6 {
		t.Fatalf("expected exactly two final leaves and six refusals: leaves=%v exhausted=%d", seen, exhausted)
	}
}

func TestOSProcessCrashReservationAndPersistence(t *testing.T) {
	for _, stage := range []Stage{AfterReserve, AfterSign, AfterPersist} {
		t.Run(fmt.Sprint(stage), func(t *testing.T) {
			dir := t.TempDir()
			if err := Create(dir, testConfig); err != nil {
				t.Fatal(err)
			}
			child := startChildSigner(t, dir, "crashed-operation", "crash", "", "0", stage)
			err := child.cmd.Wait()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("process did not crash at the intended stage: %v", err)
			}
			if child.output.Len() != 0 {
				t.Fatal("crashed process released a signature before its exit")
			}
			ks, err := Open(dir) // OS exit must also release the process lock.
			if err != nil {
				t.Fatal(err)
			}
			defer ks.Close()
			next, err := ks.Next()
			if err != nil || next != 1 {
				t.Fatalf("crashed reservation was not durable: %d %v", next, err)
			}
			if stage == AfterPersist {
				records, err := ks.Journal()
				if err != nil || len(records) != 1 {
					t.Fatal("persisted signature was lost")
				}
				sig, q := mustSign(t, ks, "crashed-operation")
				if q != 0 || hex.EncodeToString(sig) != records[0].Signature {
					t.Fatal("retry did not return the exact persisted signature")
				}
			}
			if _, q := mustSign(t, ks, "fresh-operation"); q != 1 {
				t.Fatal("process crash made a reserved leaf available again")
			}
		})
	}
}

func TestGoroutinesCompeteForFinalOrdinaryCapacity(t *testing.T) {
	_, ks := newStore(t)
	if err := ks.writeState(stateFile{Next: 28}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[uint32]bool{}
	exhausted := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, q, err := ks.Sign(digest(fmt.Sprintf("last-worker-%d", i)), false)
			mu.Lock()
			defer mu.Unlock()
			if errors.Is(err, ErrExhausted) {
				exhausted++
				return
			}
			if err != nil || seen[q] {
				t.Errorf("invalid shared-handle result: leaf %d, %v", q, err)
				return
			}
			seen[q] = true
		}(i)
	}
	wg.Wait()
	if len(seen) != 2 || !seen[28] || !seen[29] || exhausted != 6 {
		t.Fatalf("ordinary capacity crossed rotation boundary: leaves=%v exhausted=%d", seen, exhausted)
	}
}
