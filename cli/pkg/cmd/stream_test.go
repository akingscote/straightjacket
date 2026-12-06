package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

func TestDurationStopsOnlyTheConsumerAndPreservesCleanupFailures(t *testing.T) {
	for _, cleanupFails := range []bool{false, true} {
		fake := testutil.New(t)
		client := fake.Client()
		var pod kube.Pod
		testutil.JSON(t, testutil.Pod(), &pod)
		stopped := false
		err := guardedStream(context.Background(), client, pod, "", 10*time.Millisecond, func(ctx context.Context) error {
			<-ctx.Done()
			stopped = true
			if cleanupFails {
				return errors.New("native cleanup failed")
			}
			return ctx.Err()
		})
		if !stopped {
			t.Fatal("reader not stopped")
		}
		if cleanupFails {
			if err == nil || !strings.Contains(err.Error(), "cleanup failed") {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if fake.Creates(false) != 0 {
			t.Fatal("duration mutated controller state")
		}
	}
}
