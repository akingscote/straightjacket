package cmd_test

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
)

func TestHTTPPreviewDefaultAndRawJSONOverride(t *testing.T) {
	for _, output := range []string{"text", "json"} {
		t.Run(output, func(t *testing.T) {
			fake := testutil.New(t)
			var out, errOut bytes.Buffer
			root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
			root.SetArgs([]string{"trace", "http", "workloads/example", "--acknowledge-sensitive", "--output", output})
			var stream []string
			fake.OnStream = func(_ context.Context, args []string, _ io.Writer) error {
				stream = args
				return nil
			}
			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(stream, "http-preview") != (output == "text") {
				t.Fatal(stream)
			}
		})
	}
}

func TestResponseBodiesOnlyKeepsHTTPPreviewAndRejectsRawOutput(t *testing.T) {
	for _, source := range []string{"http", "network"} {
		for _, output := range []string{"text", "json"} {
			t.Run(source+"/"+output, func(t *testing.T) {
				fake := testutil.New(t)
				var out, errOut bytes.Buffer
				root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
				root.SetArgs([]string{"trace", source, "workloads/example", "--acknowledge-sensitive", "--response-bodies-only", "--output", output})
				var stream []string
				fake.OnStream = func(_ context.Context, args []string, _ io.Writer) error {
					stream = args
					return nil
				}
				err := root.ExecuteContext(context.Background())
				if source != "http" || output != "text" {
					if err == nil || !strings.Contains(err.Error(), "--response-bodies-only requires") || stream != nil {
						t.Fatalf("err=%v stream=%v", err, stream)
					}
				} else if err != nil || !slices.Contains(stream, "http-preview") || !slices.Contains(stream, "--response-bodies-only") {
					t.Fatalf("err=%v stream=%v", err, stream)
				}
			})
		}
	}
}
