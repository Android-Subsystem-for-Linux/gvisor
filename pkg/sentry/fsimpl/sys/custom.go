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

package sys

import (
	"bytes"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// DynamicContent generates a read-only sysfs file's contents on read.
type DynamicContent func(ctx context.Context, buf *bytes.Buffer) error

// CustomDir describes a read-only directory subtree to merge into /sys.
type CustomDir struct {
	Dirs     map[string]*CustomDir
	Files    map[string]string
	Dynamic  map[string]DynamicContent
	Symlinks map[string]string
}

// CustomSysfs describes additional sysfs subtrees merged into /sys on mount.
type CustomSysfs struct {
	Devices map[string]*CustomDir
	Class   map[string]*CustomDir
	Bus     map[string]*CustomDir
	DevChar map[string]string
}

// +stateify savable
type dynamicFile struct {
	kernfs.DynamicBytesFile
	gen DynamicContent `state:"nosave"`
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *dynamicFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	if f.gen == nil {
		return linuxerr.ENODEV
	}
	return f.gen(ctx, buf)
}

// StatFS implements kernfs.Inode.StatFS.
func (*dynamicFile) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.SYSFS_MAGIC), nil
}

func (fs *filesystem) newDynamicFile(ctx context.Context, creds *auth.Credentials, mode linux.FileMode, gen DynamicContent) kernfs.Inode {
	f := &dynamicFile{gen: gen}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, mode)
	return f
}

func putInode(ctx context.Context, entries map[string]kernfs.Inode, name string, inode kernfs.Inode) {
	if old, ok := entries[name]; ok {
		old.DecRef(ctx)
	}
	entries[name] = inode
}

func (fs *filesystem) buildCustomDir(ctx context.Context, creds *auth.Credentials, d *CustomDir) kernfs.Inode {
	if d == nil {
		return fs.newDir(ctx, creds, defaultSysDirMode, nil)
	}
	entries := make(map[string]kernfs.Inode, len(d.Dirs)+len(d.Files)+len(d.Dynamic)+len(d.Symlinks))
	for name, content := range d.Files {
		putInode(ctx, entries, name, fs.newStaticFile(ctx, creds, defaultSysMode, content))
	}
	for name, gen := range d.Dynamic {
		putInode(ctx, entries, name, fs.newDynamicFile(ctx, creds, defaultSysMode, gen))
	}
	for name, target := range d.Symlinks {
		putInode(ctx, entries, name, kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target))
	}
	for name, sub := range d.Dirs {
		putInode(ctx, entries, name, fs.buildCustomDir(ctx, creds, sub))
	}
	return fs.newDir(ctx, creds, defaultSysDirMode, entries)
}

func (fs *filesystem) replaceStaticChild(ctx context.Context, dst *dir, name string, child kernfs.Inode) {
	if existing, err := dst.OrderedChildren.Lookup(ctx, name); err == nil {
		wasDir := existing.Mode().IsDir()
		existing.DecRef(ctx)
		if dst.OrderedChildren.RemoveStatic(ctx, name) == nil && wasDir {
			dst.DecLinks()
		}
	}
	dst.IncLinks(dst.OrderedChildren.Populate(map[string]kernfs.Inode{name: child}))
}

func (fs *filesystem) mergeCustomDir(ctx context.Context, creds *auth.Credentials, dst *dir, d *CustomDir) {
	if d == nil {
		return
	}
	for name, content := range d.Files {
		fs.replaceStaticChild(ctx, dst, name, fs.newStaticFile(ctx, creds, defaultSysMode, content))
	}
	for name, gen := range d.Dynamic {
		fs.replaceStaticChild(ctx, dst, name, fs.newDynamicFile(ctx, creds, defaultSysMode, gen))
	}
	for name, target := range d.Symlinks {
		fs.replaceStaticChild(ctx, dst, name, kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target))
	}
	for name, sub := range d.Dirs {
		if existing, err := dst.OrderedChildren.Lookup(ctx, name); err == nil {
			existingDir, ok := existing.(*dir)
			existing.DecRef(ctx)
			if ok {
				fs.mergeCustomDir(ctx, creds, existingDir, sub)
				continue
			}
		}
		fs.replaceStaticChild(ctx, dst, name, fs.buildCustomDir(ctx, creds, sub))
	}
}

func (fs *filesystem) mergeCustomEntry(ctx context.Context, creds *auth.Credentials, parent map[string]kernfs.Inode, name string, d *CustomDir) {
	if existing, ok := parent[name]; ok {
		if existingDir, ok := existing.(*dir); ok {
			fs.mergeCustomDir(ctx, creds, existingDir, d)
			return
		}
	}
	putInode(ctx, parent, name, fs.buildCustomDir(ctx, creds, d))
}

func (fs *filesystem) applyCustomSysfs(
	ctx context.Context,
	creds *auth.Credentials,
	custom *CustomSysfs,
	devicesSub, classSub, busSub, devCharSub map[string]kernfs.Inode,
) {
	if custom == nil {
		return
	}
	for name, d := range custom.Devices {
		fs.mergeCustomEntry(ctx, creds, devicesSub, name, d)
	}
	for name, d := range custom.Class {
		fs.mergeCustomEntry(ctx, creds, classSub, name, d)
	}
	for name, d := range custom.Bus {
		fs.mergeCustomEntry(ctx, creds, busSub, name, d)
	}
	for name, target := range custom.DevChar {
		putInode(ctx, devCharSub, name, kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target))
	}
}
