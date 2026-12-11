// Command sscheck-gui is sscheck's desktop app: import servers, set the scan
// options, scan them and read the results and their summary.
package main

import (
	"context"
	"log"
	"time"

	"github.com/nsgo-dev/nsgo"

	"github.com/statoon54/sscheck/internal/checker"
	"github.com/statoon54/sscheck/internal/config"
)

func main() {
	path, err := config.Path()
	if err != nil {
		log.Fatalf("sscheck-gui: locate the config file: %v", err)
	}
	nsgo.Run(NewRoot(Deps{ConfigPath: path, Scan: realScan, Now: time.Now}), nsgo.WindowSize(1100, 720))
}

// realScan scans with internal/checker. The checker takes no context, so a
// scan cannot be cancelled and ctx is ignored.
func realScan(_ context.Context, targets []string, opts checker.Options, progress func(done, total int, r *checker.Result)) []*checker.Result { //nolint:gocritic // ScanFunc takes Options by value
	return checker.New(&opts).CheckAllWithProgress(targets, progress)
}
