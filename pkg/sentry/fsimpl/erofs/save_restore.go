// Copyright 2023 The gVisor Authors.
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

package erofs

import (
	goContext "context"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// ImageRange specifies the byte range of an EROFS image within its host FD.
type ImageRange struct {
	Offset int64
	Size   int64
}

type restoreImageRangesKey struct{}

// WithRestoreImageRanges associates optional host file byte ranges with EROFS
// filesystem resource IDs during restore. Resources omitted from ranges open
// the entire file starting at offset 0.
func WithRestoreImageRanges(ctx context.Context, ranges map[checkpoint.ResourceID]ImageRange) context.Context {
	return context.WithValue(ctx, restoreImageRangesKey{}, ranges)
}

func restoreImageRangesFromContext(ctx goContext.Context) map[checkpoint.ResourceID]ImageRange {
	ranges, _ := ctx.Value(restoreImageRangesKey{}).(map[checkpoint.ResourceID]ImageRange)
	return ranges
}

// afterLoad is called by stateify.
func (fs *filesystem) afterLoad(ctx goContext.Context) {
	fs.memoryFile = pgalloc.MemoryFileFromContext(ctx)
	fdmap := vfs.RestoreFilesystemFDMapFromContext(ctx)
	fd, ok := fdmap[fs.iopts.UniqueID]
	if !ok {
		panic(fmt.Sprintf("no image FD available for filesystem with unique ID %q, map: %#v", fs.iopts.UniqueID, fdmap))
	}
	var r ImageRange
	if ranges := restoreImageRangesFromContext(ctx); ranges != nil {
		r = ranges[fs.iopts.UniqueID]
	}
	f := os.NewFile(uintptr(fd), "EROFS image file")
	newImage, err := erofs.OpenImageRange(f, r.Offset, r.Size)
	if err != nil {
		f.Close()
		panic(fmt.Sprintf("erofs.OpenImageRange failed: %v", err))
	}
	if got, want := newImage.SuperBlock(), fs.image.SuperBlock(); got != want {
		newImage.Close()
		panic(fmt.Sprintf("superblock mismatch detected on restore, got %+v, expected %+v", got, want))
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		log.Warningf("erofs.filesystem.afterLoad: fstatfs failed, defaulting to using mmap for reads: %v", err)
		fs.useReadForIO = false
	} else {
		fs.useReadForIO = st.Type == linux.FUSE_SUPER_MAGIC
	}
	// We need to update the image in place, as there are other pointers
	// pointing to this image as well.
	*fs.image = *newImage
}

// saveParent is called by stateify.
func (d *dentry) saveParent() *dentry {
	return d.parent.Load()
}

// loadParent is called by stateify.
func (d *dentry) loadParent(_ goContext.Context, parent *dentry) {
	d.parent.Store(parent)
}

// afterLoad is called by stateify.
func (d *dentry) afterLoad(goContext.Context) {
	if d.refs.Load() != -1 {
		refs.Register(d)
	}
}
