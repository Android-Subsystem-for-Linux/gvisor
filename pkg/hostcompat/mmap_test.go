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

//go:build linux

package hostcompat

import (
	"math"
	"testing"
)

func TestRoundUpToPageSize(t *testing.T) {
	cases := []struct {
		addr, pageSize, want uint64
	}{
		{0, 16384, 0},
		{4096, 16384, 16384},
		{16384, 16384, 16384},
		{20480, 16384, 32768},
		{32768, 65536, 65536},
		{math.MaxUint64 - 4095, 16384, math.MaxUint64 - 4095},
	}
	for _, tc := range cases {
		if got := roundUpToPageSize(tc.addr, tc.pageSize); got != tc.want {
			t.Errorf("roundUpToPageSize(%d, %d) = %d, want %d", tc.addr, tc.pageSize, got, tc.want)
		}
	}
}

func TestFallbackMMapMinAddr(t *testing.T) {
	if got := fallbackMMapMinAddr(4096); got != 32768 {
		t.Errorf("fallbackMMapMinAddr(4096) = %d, want 32768", got)
	}
	if got := fallbackMMapMinAddr(16384); got != 32768 {
		t.Errorf("fallbackMMapMinAddr(16384) = %d, want 32768", got)
	}
	if got := fallbackMMapMinAddr(65536); got != 65536 {
		t.Errorf("fallbackMMapMinAddr(65536) = %d, want 65536", got)
	}
}
