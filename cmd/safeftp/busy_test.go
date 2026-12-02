package main

import (
	"net/netip"
	"testing"

	"github.com/saddemu/safeftp/internal/server"
)

func TestBusyFollowsActiveDownloads(t *testing.T) {
	dl := server.NewDownloadLimiter(2, 4)
	busy := busyFunc(dl)
	if busy() {
		t.Fatal("busy with no download")
	}
	rel, ok := dl.Acquire(netip.MustParseAddr("192.0.2.1"))
	if !ok {
		t.Fatal("acquire")
	}
	if !busy() {
		t.Fatal("not busy during a download")
	}
	rel()
	if busy() {
		t.Fatal("still busy after release")
	}
}
