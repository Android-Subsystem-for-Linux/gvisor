// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fsutil

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

const testSealFutureWrite = 0x0010

func createTempSizedFD(t *testing.T, flags int, content []byte) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Truncate(path, int64(hostarch.PageSize)); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Open(%#x): %v", flags, err)
	}
	return fd, path
}

func readMapped(t *testing.T, bs safemem.BlockSeq, n int) []byte {
	t.Helper()
	out := make([]byte, n)
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(out)), bs.TakeFirst(n)); err != nil {
		t.Fatalf("CopySeq read: %v", err)
	}
	return out
}

func writeMapped(t *testing.T, bs safemem.BlockSeq, data []byte) {
	t.Helper()
	if _, err := safemem.CopySeq(bs.TakeFirst(len(data)), safemem.BlockSeqOf(safemem.BlockFromSafeSlice(data))); err != nil {
		t.Fatalf("CopySeq write: %v", err)
	}
}

func TestMmapCachedFileRDWRInPlaceUpgrade(t *testing.T) {
	initial := []byte("hello-mmap-cached")
	fd, path := createTempSizedFD(t, unix.O_RDWR, initial)

	var f MmapCachedFile
	f.SetFD(fd)
	fr := memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(hostarch.PageSize)}
	f.AddMapping(ar, 0)
	defer func() {
		f.RemoveMapping(ar, 0)
		f.MappableRelease()
	}()

	roSeq, err := f.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal(Read): %v", err)
	}
	if got := readMapped(t, roSeq, len(initial)); !bytes.Equal(got, initial) {
		t.Fatalf("read = %q, want %q", got, initial)
	}
	roAddr := roSeq.Head().Addr()

	f.mapsMu.Lock()
	m0 := f.mappings[0]
	f.mapsMu.Unlock()
	if m0.private || m0.writable {
		t.Fatalf("initial RO mapping = %+v, want writable=false private=false", m0)
	}

	rwSeq, err := f.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal(ReadWrite): %v", err)
	}
	if gotAddr := rwSeq.Head().Addr(); gotAddr != roAddr {
		t.Fatalf("O_RDWR upgrade remapped %#x -> %#x, want in-place mprotect", roAddr, gotAddr)
	}
	f.mapsMu.Lock()
	oldCount := len(f.oldMappings)
	m1 := f.mappings[0]
	f.mapsMu.Unlock()
	if oldCount != 0 {
		t.Fatalf("oldMappings count = %d, want 0 after in-place mprotect", oldCount)
	}
	if !m1.writable || m1.private {
		t.Fatalf("upgraded mapping = %+v, want writable=true private=false", m1)
	}

	updated := []byte("upgraded-in-place")
	writeMapped(t, rwSeq, updated)
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(disk[:len(updated)], updated) {
		t.Fatalf("disk contents = %q, want %q", disk[:len(updated)], updated)
	}
}

func TestMmapCachedFileRDONLYDup3Upgrade(t *testing.T) {
	initial := []byte("ro-before-dup3")
	roFD, path := createTempSizedFD(t, unix.O_RDONLY, initial)

	var f MmapCachedFile
	f.SetFD(roFD)
	fr := memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(hostarch.PageSize)}
	f.AddMapping(ar, 0)
	defer func() {
		f.RemoveMapping(ar, 0)
		f.MappableRelease()
	}()

	roSeq, err := f.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal(Read) on O_RDONLY: %v", err)
	}
	if got := readMapped(t, roSeq, len(initial)); !bytes.Equal(got, initial) {
		t.Fatalf("read = %q, want %q", got, initial)
	}
	roAddr := roSeq.Head().Addr()

	// Without dup3, writable upgrade must fail with EACCES and keep m intact.
	if _, err := f.MapInternal(fr, hostarch.ReadWrite); !errors.Is(err, unix.EACCES) {
		t.Fatalf("MapInternal(ReadWrite) on O_RDONLY err = %v, want EACCES", err)
	}

	// Replace roFD with an O_RDWR open file description via dup3, matching
	// decorfs/gofer ensureSharedHandle.
	rwFD, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Open(O_RDWR): %v", err)
	}
	if err := unix.Dup3(rwFD, roFD, unix.O_CLOEXEC); err != nil {
		_ = unix.Close(rwFD)
		t.Fatalf("Dup3: %v", err)
	}
	_ = unix.Close(rwFD)

	rwSeq, err := f.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal(ReadWrite) after dup3: %v", err)
	}
	if rwSeq.Head().Addr() == roAddr {
		t.Fatalf("expected new writable mapping after dup3, got same addr %#x", roAddr)
	}
	f.mapsMu.Lock()
	oldCount := len(f.oldMappings)
	f.mapsMu.Unlock()
	if oldCount != 1 {
		t.Fatalf("oldMappings count = %d, want 1", oldCount)
	}

	updated := []byte("rw-after-dup3!")
	writeMapped(t, rwSeq, updated)
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(disk[:len(updated)], updated) {
		t.Fatalf("disk contents = %q, want %q", disk[:len(updated)], updated)
	}
	// Old read-only internal mapping remains valid and observes the shared write.
	if got := readMapped(t, roSeq, len(updated)); !bytes.Equal(got, updated) {
		t.Fatalf("retained roSeq read = %q, want %q", got, updated)
	}
}

func createSealedMemFD(t *testing.T, content []byte, seals int) int {
	t.Helper()
	fd, err := memutil.CreateMemFD("fsutil-test-sealed", linux.MFD_CLOEXEC|linux.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	if err := unix.Ftruncate(fd, int64(hostarch.PageSize)); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("Ftruncate: %v", err)
	}
	if _, err := unix.Pwrite(fd, content, 0); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("Pwrite: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), linux.F_ADD_SEALS, seals); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EINVAL) && seals&testSealFutureWrite != 0 {
			t.Skipf("host kernel does not support F_SEAL_FUTURE_WRITE: %v", err)
		}
		t.Fatalf("F_ADD_SEALS(%#x): %v", seals, err)
	}
	return fd
}

func TestMmapCachedFileWriteSealedMemFD(t *testing.T) {
	payload := []byte("sealed-keymap-bytes")
	fd := createSealedMemFD(t, payload, linux.F_SEAL_SHRINK|linux.F_SEAL_GROW|linux.F_SEAL_WRITE)

	var f MmapCachedFile
	f.SetFD(fd)
	fr := memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(hostarch.PageSize)}
	f.AddMapping(ar, 0)
	defer func() {
		f.RemoveMapping(ar, 0)
		f.MappableRelease()
	}()

	roSeq, err := f.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal(Read) on F_SEAL_WRITE memfd: %v", err)
	}
	if got := readMapped(t, roSeq, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("read = %q, want %q", got, payload)
	}
	f.mapsMu.Lock()
	m := f.mappings[0]
	f.mapsMu.Unlock()
	// Linux < 6.6 returns EPERM for MAP_SHARED|PROT_READ on F_SEAL_WRITE O_RDWR
	// memfds and takes the MAP_PRIVATE fallback (private=true); Linux >= 6.6
	// clears VM_MAYWRITE on MAP_SHARED directly (private=false). Both must stay
	// non-writable and reject MapInternal(ReadWrite) with EPERM.
	if m.writable {
		t.Fatalf("F_SEAL_WRITE RO mapping = %+v, want writable=false", m)
	}

	// Upgrading must reject writable access with EPERM on both kernel versions.
	if _, err := f.MapInternal(fr, hostarch.ReadWrite); !errors.Is(err, unix.EPERM) {
		t.Fatalf("MapInternal(ReadWrite) on F_SEAL_WRITE memfd err = %v, want EPERM", err)
	}
	f.mapsMu.Lock()
	mAfter := f.mappings[0]
	f.mapsMu.Unlock()
	if mAfter != m {
		t.Fatalf("mapping mutated after failed upgrade: got %+v, want %+v", mAfter, m)
	}

	// Deterministically verify the MAP_PRIVATE fallback guard even on Linux
	// >= 6.6 kernels where MAP_SHARED|PROT_READ succeeded above: if a chunk
	// was mapped MAP_PRIVATE (private=true), upgrading MUST skip SYS_MPROTECT
	// (which would silently succeed with CoW) and return EPERM via MAP_SHARED.
	t.Run("private_fallback_never_mprotects", func(t *testing.T) {
		fd2 := createSealedMemFD(t, payload, linux.F_SEAL_SHRINK|linux.F_SEAL_GROW|linux.F_SEAL_WRITE)
		var pf MmapCachedFile
		pf.SetFD(fd2)
		pf.AddMapping(ar, 0)
		defer func() {
			pf.RemoveMapping(ar, 0)
			pf.MappableRelease()
		}()
		addr, _, errno := unix.Syscall6(
			unix.SYS_MMAP, 0, uintptr(chunkSize()),
			unix.PROT_READ, unix.MAP_PRIVATE, uintptr(fd2), 0)
		if errno != 0 {
			t.Fatalf("mmap(MAP_PRIVATE): %v", errno)
		}
		pf.mapsMu.Lock()
		pf.mappings = map[uint64]mapping{0: {addr: addr, writable: false, private: true}}
		pf.mapsMu.Unlock()

		if _, err := pf.MapInternal(fr, hostarch.ReadWrite); !errors.Is(err, unix.EPERM) {
			t.Fatalf("MapInternal(ReadWrite) on private fallback chunk err = %v, want EPERM", err)
		}
	})
}

func TestMmapCachedFileFutureWriteSealedMemFD(t *testing.T) {
	payload := []byte("future-write-sealed")
	fd := createSealedMemFD(t, payload, linux.F_SEAL_SHRINK|linux.F_SEAL_GROW|testSealFutureWrite)

	var f MmapCachedFile
	f.SetFD(fd)
	fr := memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(hostarch.PageSize)}
	f.AddMapping(ar, 0)
	defer func() {
		f.RemoveMapping(ar, 0)
		f.MappableRelease()
	}()

	roSeq, err := f.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal(Read) on F_SEAL_FUTURE_WRITE memfd: %v", err)
	}
	if got := readMapped(t, roSeq, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("read = %q, want %q", got, payload)
	}

	// Linux clears VM_MAYWRITE on F_SEAL_FUTURE_WRITE MAP_SHARED VMAs, so
	// mprotect returns EACCES and the MAP_SHARED fallback returns EPERM.
	if _, err := f.MapInternal(fr, hostarch.ReadWrite); !errors.Is(err, unix.EPERM) {
		t.Fatalf("MapInternal(ReadWrite) on F_SEAL_FUTURE_WRITE memfd err = %v, want EPERM", err)
	}
}

func TestMmapCachedFileRegenerateMappings(t *testing.T) {
	fr := memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(hostarch.PageSize)}

	t.Run("RDWR_preserves_in_place_upgrade", func(t *testing.T) {
		fd1, _ := createTempSizedFD(t, unix.O_RDWR, []byte("old-file"))
		fd2, path2 := createTempSizedFD(t, unix.O_RDWR, []byte("new-file"))
		defer func() { _ = unix.Close(fd2) }()

		var f MmapCachedFile
		f.SetFD(fd1)
		f.AddMapping(ar, 0)
		defer func() {
			f.RemoveMapping(ar, 0)
			f.MappableRelease()
		}()

		if _, err := f.MapInternal(fr, hostarch.Read); err != nil {
			t.Fatalf("MapInternal(Read): %v", err)
		}
		if err := f.RegenerateMappings(fd2, func() error {
			return unix.Dup3(fd2, fd1, unix.O_CLOEXEC)
		}); err != nil {
			t.Fatalf("RegenerateMappings: %v", err)
		}

		roSeq, err := f.MapInternal(fr, hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal(Read) after regen: %v", err)
		}
		if got := readMapped(t, roSeq, 8); string(got) != "new-file" {
			t.Fatalf("read after regen = %q, want %q", got, "new-file")
		}
		regenAddr := roSeq.Head().Addr()

		rwSeq, err := f.MapInternal(fr, hostarch.ReadWrite)
		if err != nil {
			t.Fatalf("MapInternal(ReadWrite) after regen: %v", err)
		}
		if rwSeq.Head().Addr() != regenAddr {
			t.Fatalf("upgrade after regen remapped %#x -> %#x, want in-place mprotect", regenAddr, rwSeq.Head().Addr())
		}
		writeMapped(t, rwSeq, []byte("mutated!"))
		disk, err := os.ReadFile(path2)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if string(disk[:8]) != "mutated!" {
			t.Fatalf("disk = %q, want %q", disk[:8], "mutated!")
		}
	})

	t.Run("sealed_memfd_fallback_and_EPERM_upgrade", func(t *testing.T) {
		fd1 := createSealedMemFD(t, []byte("sealed-1"), linux.F_SEAL_SHRINK|linux.F_SEAL_GROW|linux.F_SEAL_WRITE)
		fd2 := createSealedMemFD(t, []byte("sealed-2"), linux.F_SEAL_SHRINK|linux.F_SEAL_GROW|linux.F_SEAL_WRITE)
		defer func() { _ = unix.Close(fd2) }()

		var f MmapCachedFile
		f.SetFD(fd1)
		f.AddMapping(ar, 0)
		defer func() {
			f.RemoveMapping(ar, 0)
			f.MappableRelease()
		}()

		if _, err := f.MapInternal(fr, hostarch.Read); err != nil {
			t.Fatalf("MapInternal(Read): %v", err)
		}
		if err := f.RegenerateMappings(fd2, func() error {
			return unix.Dup3(fd2, fd1, unix.O_CLOEXEC)
		}); err != nil {
			t.Fatalf("RegenerateMappings(sealed): %v", err)
		}

		roSeq, err := f.MapInternal(fr, hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal(Read) after sealed regen: %v", err)
		}
		if got := readMapped(t, roSeq, 8); string(got) != "sealed-2" {
			t.Fatalf("read after sealed regen = %q, want %q", got, "sealed-2")
		}
		f.mapsMu.Lock()
		m := f.mappings[0]
		f.mapsMu.Unlock()
		if m.writable {
			t.Fatalf("regenerated sealed mapping = %+v, want writable=false", m)
		}
		if _, err := f.MapInternal(fr, hostarch.ReadWrite); !errors.Is(err, unix.EPERM) {
			t.Fatalf("MapInternal(ReadWrite) after sealed regen err = %v, want EPERM", err)
		}
	})
}
