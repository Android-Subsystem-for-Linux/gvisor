// Copyright 2020 The gVisor Authors.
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

// Package eventfd implements event fds.
package eventfd

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fdnotifier"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// EventFileDescription implements vfs.FileDescriptionImpl for file-based event
// notification (eventfd). Eventfds are usually internal to the Sentry but in
// certain situations they may be converted into a host-backed eventfd.
//
// +stateify savable
type EventFileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	// queue is used to notify interested parties when the event object
	// becomes readable or writable.
	queue waiter.Queue

	mu sync.Mutex `state:"nosave"`

	// val is the current value of the event counter.
	//
	// +checklocks:mu
	val uint64

	// semMode specifies whether the event is in "semaphore" mode and is
	// immutable after construction.
	semMode bool

	// hostfd is the backing host eventfd, or -1 if none is installed.
	// A reference to vfsfd keeps an installed fd open after mu is released.
	//
	// +checklocks:mu
	hostfd int

	// sentryOwnedHostfd indicates that HostFD created hostfd rather than
	// NewFromHost importing it. Only sentry-created host FDs support
	// save/restore.
	//
	// +checklocks:mu
	sentryOwnedHostfd bool

	// hostfdState contains the counter bytes captured by beforeSave and
	// consumed by afterLoad while ordinary Sentry execution is excluded.
	// checklocks cannot express this checkpoint-owned lifecycle phase.
	hostfdState [8]byte

	// hostIOMu serializes non-blocking readiness checks and host I/O on
	// imported (!sentryOwnedHostfd) eventfds so concurrent guest callers
	// cannot race between poll and a blocking read/write without holding mu
	// across syscalls or user-memory copies.
	hostIOMu sync.Mutex `state:"nosave"`
}

var _ vfs.FileDescriptionImpl = (*EventFileDescription)(nil)

// New creates a new event fd.
func New(ctx context.Context, vfsObj *vfs.VirtualFilesystem, initVal uint64, semMode bool, flags uint32) (*vfs.FileDescription, error) {
	vd := vfsObj.NewAnonVirtualDentry("[eventfd]")
	defer vd.DecRef(ctx)
	efd := &EventFileDescription{
		val:     initVal,
		semMode: semMode,
		hostfd:  -1,
	}
	if err := efd.vfsfd.Init(efd, flags, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
		DenySpliceIn:      true,
	}); err != nil {
		return nil, err
	}
	return &efd.vfsfd, nil
}

// NewFromHost creates a new event fd, taking ownership of hostfd on success.
func NewFromHost(ctx context.Context, vfsObj *vfs.VirtualFilesystem, hostfd int, flags uint32) (*vfs.FileDescription, error) {
	semMode := flags&linux.EFD_SEMAPHORE != 0
	fd, err := New(ctx, vfsObj, 0, semMode, flags)
	if err != nil {
		return nil, err
	}
	efd := fd.Impl().(*EventFileDescription)
	if err := fdnotifier.AddFD(int32(hostfd), &efd.queue); err != nil {
		fd.DecRef(ctx)
		return nil, err
	}
	// New returned an unshared file. checklocks cannot recover that private
	// ownership through the returned FileDescription and its Impl accessor.
	efd.hostfd = hostfd // +checklocksignore
	return fd, nil
}

// HostFD returns the host eventfd associated with this event. The descriptor
// is borrowed, not duplicated; callers must retain a reference to the
// associated vfs.FileDescription while using it.
//
// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) HostFD() (int, error) {
	efd.mu.Lock()
	defer efd.mu.Unlock()
	if efd.hostfd >= 0 {
		return efd.hostfd, nil
	}

	flags := linux.EFD_NONBLOCK
	if efd.semMode {
		flags |= linux.EFD_SEMAPHORE
	}

	// eventfd2 accepts a 32-bit initial value, but writes can raise the
	// counter above that before a device asks for a host fd.
	initVal := uint32(efd.val)
	fd, err := unix.Eventfd(uint(initVal), flags)
	if err != nil {
		return -1, err
	}
	if rest := efd.val - uint64(initVal); rest != 0 {
		err = hostWrite(fd, rest)
	}
	if err == nil {
		err = fdnotifier.AddFD(int32(fd), &efd.queue)
	}
	if err != nil {
		if closeErr := unix.Close(fd); closeErr != nil {
			log.Warningf("close(%d) eventfd failed: %v", fd, closeErr)
		}
		return -1, err
	}

	efd.val = 0
	efd.hostfd = fd
	efd.sentryOwnedHostfd = true
	return efd.hostfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release.
//
// +checklocksexclude:efd.mu
func (efd *EventFileDescription) Release(context.Context) {
	efd.mu.Lock()
	defer efd.mu.Unlock()
	if efd.hostfd >= 0 {
		fdnotifier.RemoveFD(int32(efd.hostfd))
		if closeErr := unix.Close(int(efd.hostfd)); closeErr != nil {
			log.Warningf("close(%d) eventfd failed: %v", efd.hostfd, closeErr)
		}
		efd.hostfd = -1
		efd.sentryOwnedHostfd = false
	}
}

// Read implements vfs.FileDescriptionImpl.Read.
//
// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	if dst.NumBytes() < 8 {
		return 0, unix.EINVAL
	}
	if err := efd.read(ctx, dst); err != nil {
		return 0, err
	}
	return 8, nil
}

// Write implements vfs.FileDescriptionImpl.Write.
//
// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) Write(ctx context.Context, src usermem.IOSequence, _ vfs.WriteOptions) (int64, error) {
	if src.NumBytes() != 8 {
		return 0, unix.EINVAL
	}
	if err := efd.write(ctx, src); err != nil {
		return 0, err
	}
	return 8, nil
}

func (efd *EventFileDescription) hostRead(ctx context.Context, fd int, imported bool, dst usermem.IOSequence) error {
	var buf [8]byte
	if imported {
		efd.hostIOMu.Lock()
		// Imported host eventfds may be shared with host peers that expect a
		// blocking open file description, so serialize readiness checks with
		// reads instead of mutating O_NONBLOCK on hostfd.
		if fdnotifier.NonBlockingPoll(int32(fd), waiter.ReadableEvents)&waiter.ReadableEvents == 0 {
			efd.hostIOMu.Unlock()
			return linuxerr.ErrWouldBlock
		}
		_, err := unix.Read(fd, buf[:])
		efd.hostIOMu.Unlock()
		if err != nil {
			if err == unix.EWOULDBLOCK {
				return linuxerr.ErrWouldBlock
			}
			return err
		}
	} else if _, err := unix.Read(fd, buf[:]); err != nil {
		if err == unix.EWOULDBLOCK {
			return linuxerr.ErrWouldBlock
		}
		return err
	}
	_, err := dst.CopyOut(ctx, buf[:])
	return err
}

// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) read(ctx context.Context, dst usermem.IOSequence) error {
	efd.mu.Lock()
	if fd := efd.hostfd; fd >= 0 {
		imported := !efd.sentryOwnedHostfd
		efd.mu.Unlock()
		return efd.hostRead(ctx, fd, imported, dst)
	}

	// We can't complete the read if the value is currently zero.
	if efd.val == 0 {
		efd.mu.Unlock()
		return linuxerr.ErrWouldBlock
	}

	// Update the value based on the mode the event is operating in.
	var val uint64
	if efd.semMode {
		val = 1
		// Consistent with Linux, this is done even if writing to memory fails.
		efd.val--
	} else {
		val = efd.val
		efd.val = 0
	}

	efd.mu.Unlock()

	// Notify writers. We do this even if we were already writable because
	// it is possible that a writer is waiting to write the maximum value
	// to the event.
	efd.queue.Notify(waiter.WritableEvents)

	var buf [8]byte
	hostarch.ByteOrder.PutUint64(buf[:], val)
	_, err := dst.CopyOut(ctx, buf[:])
	return err
}

func hostWrite(fd int, val uint64) error {
	var buf [8]byte
	hostarch.ByteOrder.PutUint64(buf[:], val)
	_, err := unix.Write(fd, buf[:])
	if err == unix.EWOULDBLOCK {
		return linuxerr.ErrWouldBlock
	}
	return err
}

// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) write(ctx context.Context, src usermem.IOSequence) error {
	var buf [8]byte
	if _, err := src.CopyIn(ctx, buf[:]); err != nil {
		return err
	}
	val := hostarch.ByteOrder.Uint64(buf[:])

	return efd.Signal(val)
}

func hostEventFDCount(fd int) (uint64, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "eventfd-count:"); ok {
			val, err := strconv.ParseUint(strings.TrimSpace(rest), 16, 64)
			if err == nil {
				return val, true
			}
			return 0, false
		}
	}
	return 0, false
}

// Signal is an internal function to signal the event fd.
//
// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) Signal(val uint64) error {
	if val == math.MaxUint64 {
		return unix.EINVAL
	}

	efd.mu.Lock()
	if fd := efd.hostfd; fd >= 0 {
		imported := !efd.sentryOwnedHostfd
		efd.mu.Unlock()
		if imported {
			efd.hostIOMu.Lock()
			defer efd.hostIOMu.Unlock()
			if val > 0 {
				if fdnotifier.NonBlockingPoll(int32(fd), waiter.WritableEvents)&waiter.WritableEvents == 0 {
					return linuxerr.ErrWouldBlock
				}
				// POLLOUT on eventfd only guarantees room for +1; inspect the
				// counter before larger writes so an overflowing write cannot
				// block the sentry on a shared blocking host FD.
				if val > 1 {
					if count, ok := hostEventFDCount(fd); ok && val > math.MaxUint64-1-count {
						return linuxerr.ErrWouldBlock
					}
				}
			}
		}
		return hostWrite(fd, val)
	}

	// We only allow writes that won't cause the value to go over the max
	// uint64 minus 1.
	if val > math.MaxUint64-1-efd.val {
		efd.mu.Unlock()
		return linuxerr.ErrWouldBlock
	}

	efd.val += val
	efd.mu.Unlock()

	// Always trigger a notification.
	efd.queue.Notify(waiter.ReadableEvents)

	return nil
}

// Readiness implements waiter.Waitable.Readiness.
//
// +checklocksexclude:efd.mu
func (efd *EventFileDescription) Readiness(mask waiter.EventMask) waiter.EventMask {
	efd.mu.Lock()
	defer efd.mu.Unlock()

	if efd.hostfd >= 0 {
		return fdnotifier.NonBlockingPoll(int32(efd.hostfd), mask)
	}

	ready := waiter.EventMask(0)
	if efd.val > 0 {
		ready |= waiter.ReadableEvents
	}

	if efd.val < math.MaxUint64-1 {
		ready |= waiter.WritableEvents
	}

	return mask & ready
}

// EventRegister implements waiter.Waitable.EventRegister.
//
// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) EventRegister(entry *waiter.Entry) error {
	efd.queue.EventRegister(entry)

	efd.mu.Lock()
	defer efd.mu.Unlock()
	if efd.hostfd >= 0 {
		if err := fdnotifier.UpdateFD(int32(efd.hostfd)); err != nil {
			efd.queue.EventUnregister(entry)
			return err
		}
	}
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
//
// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) EventUnregister(entry *waiter.Entry) {
	efd.queue.EventUnregister(entry)

	efd.mu.Lock()
	defer efd.mu.Unlock()
	if efd.hostfd >= 0 {
		if err := fdnotifier.UpdateFD(int32(efd.hostfd)); err != nil {
			panic(fmt.Sprint("UpdateFD:", err))
		}
	}
}

// Epollable implements FileDescriptionImpl.Epollable.
func (efd *EventFileDescription) Epollable() bool {
	return true
}
