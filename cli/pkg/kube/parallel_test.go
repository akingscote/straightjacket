package kube_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

func TestParallelChecksOverlapAndJoinBeforeReturning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	check := func(ctx context.Context) error {
		started <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	done := make(chan error, 1)
	go func() { done <- kube.ParallelChecks(ctx, check, check) }()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("independent checks did not overlap")
		}
	}
	select {
	case <-done:
		t.Fatal("returned before all reads finished")
	default:
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestParallelChecksCancelSiblingsAndPreserveFailure(t *testing.T) {
	failure := errors.New("identity changed")
	stopped := make(chan struct{})
	err := kube.ParallelChecks(context.Background(),
		func(context.Context) error { return failure },
		func(ctx context.Context) error {
			<-ctx.Done()
			close(stopped)
			return ctx.Err()
		},
	)
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("returned before sibling cleanup")
	}
}
