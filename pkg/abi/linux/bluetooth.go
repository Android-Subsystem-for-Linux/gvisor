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

package linux

import (
	"io"
	"structs"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal"
)

// Bluetooth protocols, from include/net/bluetooth/bluetooth.h.
const (
	BTPROTO_L2CAP  = 0
	BTPROTO_HCI    = 1
	BTPROTO_SCO    = 2
	BTPROTO_RFCOMM = 3
	BTPROTO_BNEP   = 4
	BTPROTO_CMTP   = 5
	BTPROTO_HIDP   = 6
	BTPROTO_AVDTP  = 7
)

// Bluetooth socket option levels, from include/net/bluetooth/bluetooth.h.
const (
	SOL_HCI       = 0
	SOL_L2CAP     = 6
	SOL_SCO       = 17
	SOL_RFCOMM    = 18
	SOL_BLUETOOTH = 274
)

// Bluetooth address types, from include/net/bluetooth/bluetooth.h.
const (
	BDADDR_BREDR     = 0x00
	BDADDR_LE_PUBLIC = 0x01
	BDADDR_LE_RANDOM = 0x02
)

// HCI socket channel identifiers, from include/net/bluetooth/hci_sock.h.
const (
	HCI_DEV_NONE        = 0xffff
	HCI_CHANNEL_RAW     = 0
	HCI_CHANNEL_USER    = 1
	HCI_CHANNEL_MONITOR = 2
	HCI_CHANNEL_CONTROL = 3
	HCI_CHANNEL_LOGGING = 4
)

// SockAddrHCI is struct sockaddr_hci, from include/net/bluetooth/hci_sock.h.
type SockAddrHCI struct {
	_       structs.HostLayout
	Family  uint16
	Dev     uint16
	Channel uint16
}

// SockAddrHCISize is the binary size of SockAddrHCI.
const SockAddrHCISize = 6

var (
	_ SockAddr             = (*SockAddrHCI)(nil)
	_ marshal.Marshallable = (*SockAddrHCI)(nil)
)

func (*SockAddrHCI) implementsSockAddr() {}

// SizeBytes implements marshal.Marshallable.SizeBytes.
func (*SockAddrHCI) SizeBytes() int { return SockAddrHCISize }

// Packed implements marshal.Marshallable.Packed.
func (*SockAddrHCI) Packed() bool { return true }

// MarshalBytes implements marshal.Marshallable.MarshalBytes.
func (s *SockAddrHCI) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint16(dst[0:2], s.Family)
	hostarch.ByteOrder.PutUint16(dst[2:4], s.Dev)
	hostarch.ByteOrder.PutUint16(dst[4:6], s.Channel)
	return dst[SockAddrHCISize:]
}

// UnmarshalBytes implements marshal.Marshallable.UnmarshalBytes.
func (s *SockAddrHCI) UnmarshalBytes(src []byte) []byte {
	s.Family = hostarch.ByteOrder.Uint16(src[0:2])
	s.Dev = hostarch.ByteOrder.Uint16(src[2:4])
	s.Channel = hostarch.ByteOrder.Uint16(src[4:6])
	return src[SockAddrHCISize:]
}

// MarshalUnsafe implements marshal.Marshallable.MarshalUnsafe.
func (s *SockAddrHCI) MarshalUnsafe(dst []byte) []byte { return s.MarshalBytes(dst) }

// UnmarshalUnsafe implements marshal.Marshallable.UnmarshalUnsafe.
func (s *SockAddrHCI) UnmarshalUnsafe(src []byte) []byte { return s.UnmarshalBytes(src) }

// CopyOutN implements marshal.Marshallable.CopyOutN.
func (s *SockAddrHCI) CopyOutN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	var buf [SockAddrHCISize]byte
	s.MarshalBytes(buf[:])
	return cc.CopyOutBytes(addr, buf[:limit])
}

// CopyOut implements marshal.Marshallable.CopyOut.
func (s *SockAddrHCI) CopyOut(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return s.CopyOutN(cc, addr, SockAddrHCISize)
}

// CopyInN implements marshal.Marshallable.CopyInN.
func (s *SockAddrHCI) CopyInN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	var buf [SockAddrHCISize]byte
	n, err := cc.CopyInBytes(addr, buf[:limit])
	if n > 0 {
		s.UnmarshalBytes(buf[:])
	}
	return n, err
}

// CopyIn implements marshal.Marshallable.CopyIn.
func (s *SockAddrHCI) CopyIn(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return s.CopyInN(cc, addr, SockAddrHCISize)
}

// WriteTo implements io.WriterTo.WriteTo.
func (s *SockAddrHCI) WriteTo(w io.Writer) (int64, error) {
	var buf [SockAddrHCISize]byte
	s.MarshalBytes(buf[:])
	n, err := w.Write(buf[:])
	return int64(n), err
}

// SockAddrL2 is struct sockaddr_l2, from include/net/bluetooth/l2cap.h.
type SockAddrL2 struct {
	_          structs.HostLayout
	Family     uint16
	PSM        uint16
	BDAddr     [6]byte
	CID        uint16
	BDAddrType uint8
	_          uint8
}

// SockAddrL2Size is the binary size of SockAddrL2.
const SockAddrL2Size = 14

var (
	_ SockAddr             = (*SockAddrL2)(nil)
	_ marshal.Marshallable = (*SockAddrL2)(nil)
)

func (*SockAddrL2) implementsSockAddr() {}

// SizeBytes implements marshal.Marshallable.SizeBytes.
func (*SockAddrL2) SizeBytes() int { return SockAddrL2Size }

// Packed implements marshal.Marshallable.Packed.
func (*SockAddrL2) Packed() bool { return true }

// MarshalBytes implements marshal.Marshallable.MarshalBytes.
func (s *SockAddrL2) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint16(dst[0:2], s.Family)
	hostarch.ByteOrder.PutUint16(dst[2:4], s.PSM)
	copy(dst[4:10], s.BDAddr[:])
	hostarch.ByteOrder.PutUint16(dst[10:12], s.CID)
	dst[12] = s.BDAddrType
	dst[13] = 0
	return dst[SockAddrL2Size:]
}

// UnmarshalBytes implements marshal.Marshallable.UnmarshalBytes.
func (s *SockAddrL2) UnmarshalBytes(src []byte) []byte {
	s.Family = hostarch.ByteOrder.Uint16(src[0:2])
	s.PSM = hostarch.ByteOrder.Uint16(src[2:4])
	copy(s.BDAddr[:], src[4:10])
	s.CID = hostarch.ByteOrder.Uint16(src[10:12])
	s.BDAddrType = src[12]
	return src[SockAddrL2Size:]
}

// MarshalUnsafe implements marshal.Marshallable.MarshalUnsafe.
func (s *SockAddrL2) MarshalUnsafe(dst []byte) []byte { return s.MarshalBytes(dst) }

// UnmarshalUnsafe implements marshal.Marshallable.UnmarshalUnsafe.
func (s *SockAddrL2) UnmarshalUnsafe(src []byte) []byte { return s.UnmarshalBytes(src) }

// CopyOutN implements marshal.Marshallable.CopyOutN.
func (s *SockAddrL2) CopyOutN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	var buf [SockAddrL2Size]byte
	s.MarshalBytes(buf[:])
	return cc.CopyOutBytes(addr, buf[:limit])
}

// CopyOut implements marshal.Marshallable.CopyOut.
func (s *SockAddrL2) CopyOut(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return s.CopyOutN(cc, addr, SockAddrL2Size)
}

// CopyInN implements marshal.Marshallable.CopyInN.
func (s *SockAddrL2) CopyInN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	var buf [SockAddrL2Size]byte
	n, err := cc.CopyInBytes(addr, buf[:limit])
	if n > 0 {
		s.UnmarshalBytes(buf[:])
	}
	return n, err
}

// CopyIn implements marshal.Marshallable.CopyIn.
func (s *SockAddrL2) CopyIn(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return s.CopyInN(cc, addr, SockAddrL2Size)
}

// WriteTo implements io.WriterTo.WriteTo.
func (s *SockAddrL2) WriteTo(w io.Writer) (int64, error) {
	var buf [SockAddrL2Size]byte
	s.MarshalBytes(buf[:])
	n, err := w.Write(buf[:])
	return int64(n), err
}

// SockAddrRC is struct sockaddr_rc, from include/net/bluetooth/rfcomm.h.
type SockAddrRC struct {
	_       structs.HostLayout
	Family  uint16
	BDAddr  [6]byte
	Channel uint8
	_       uint8
}

// SockAddrRCSize is the binary size of SockAddrRC.
const SockAddrRCSize = 10

var (
	_ SockAddr             = (*SockAddrRC)(nil)
	_ marshal.Marshallable = (*SockAddrRC)(nil)
)

func (*SockAddrRC) implementsSockAddr() {}

// SizeBytes implements marshal.Marshallable.SizeBytes.
func (*SockAddrRC) SizeBytes() int { return SockAddrRCSize }

// Packed implements marshal.Marshallable.Packed.
func (*SockAddrRC) Packed() bool { return true }

// MarshalBytes implements marshal.Marshallable.MarshalBytes.
func (s *SockAddrRC) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint16(dst[0:2], s.Family)
	copy(dst[2:8], s.BDAddr[:])
	dst[8] = s.Channel
	dst[9] = 0
	return dst[SockAddrRCSize:]
}

// UnmarshalBytes implements marshal.Marshallable.UnmarshalBytes.
func (s *SockAddrRC) UnmarshalBytes(src []byte) []byte {
	s.Family = hostarch.ByteOrder.Uint16(src[0:2])
	copy(s.BDAddr[:], src[2:8])
	s.Channel = src[8]
	return src[SockAddrRCSize:]
}

// MarshalUnsafe implements marshal.Marshallable.MarshalUnsafe.
func (s *SockAddrRC) MarshalUnsafe(dst []byte) []byte { return s.MarshalBytes(dst) }

// UnmarshalUnsafe implements marshal.Marshallable.UnmarshalUnsafe.
func (s *SockAddrRC) UnmarshalUnsafe(src []byte) []byte { return s.UnmarshalBytes(src) }

// CopyOutN implements marshal.Marshallable.CopyOutN.
func (s *SockAddrRC) CopyOutN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	var buf [SockAddrRCSize]byte
	s.MarshalBytes(buf[:])
	return cc.CopyOutBytes(addr, buf[:limit])
}

// CopyOut implements marshal.Marshallable.CopyOut.
func (s *SockAddrRC) CopyOut(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return s.CopyOutN(cc, addr, SockAddrRCSize)
}

// CopyInN implements marshal.Marshallable.CopyInN.
func (s *SockAddrRC) CopyInN(cc marshal.CopyContext, addr hostarch.Addr, limit int) (int, error) {
	var buf [SockAddrRCSize]byte
	n, err := cc.CopyInBytes(addr, buf[:limit])
	if n > 0 {
		s.UnmarshalBytes(buf[:])
	}
	return n, err
}

// CopyIn implements marshal.Marshallable.CopyIn.
func (s *SockAddrRC) CopyIn(cc marshal.CopyContext, addr hostarch.Addr) (int, error) {
	return s.CopyInN(cc, addr, SockAddrRCSize)
}

// WriteTo implements io.WriterTo.WriteTo.
func (s *SockAddrRC) WriteTo(w io.Writer) (int64, error) {
	var buf [SockAddrRCSize]byte
	s.MarshalBytes(buf[:])
	n, err := w.Write(buf[:])
	return int64(n), err
}
