package inner

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestReadCString(t *testing.T) {
	page := os.Getpagesize()
	mem, err := unix.Mmap(-1, 0, 2*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Syscall(unix.SYS_MUNMAP, uintptr(unsafe.Pointer(&mem[0])), uintptr(page), 0)

	f, err := os.Open("/proc/self/mem")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	base := uint64(uintptr(unsafe.Pointer(&mem[0])))

	copy(mem[page-4:], "/a/b/c\x00")
	if s, err := readCString(f, base+uint64(page-4)); err != nil || s != "/a/b/c" {
		t.Errorf("across a page boundary: %q %v", s, err)
	}

	copy(mem[page-3:], "/x\x00")
	copy(mem[page-6:], "/y")
	if _, _, errno := unix.Syscall(unix.SYS_MUNMAP, uintptr(base)+uintptr(page), uintptr(page), 0); errno != 0 {
		t.Fatal(errno)
	}
	if s, err := readCString(f, base+uint64(page-3)); err != nil || s != "/x" {
		t.Errorf("NUL right before an unmapped page: %q %v", s, err)
	}
	mem[page-1] = 'z'
	if _, err := readCString(f, base+uint64(page-3)); err == nil {
		t.Error("expected an error when the string runs into an unmapped page")
	}
}
