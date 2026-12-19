package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filter "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type testStream struct {
	extproc.ExternalProcessor_ProcessServer
	ctx      context.Context
	requests []*extproc.ProcessingRequest
	replies  []*extproc.ProcessingResponse
}

func (s *testStream) Context() context.Context { return s.ctx }
func (s *testStream) Recv() (*extproc.ProcessingRequest, error) {
	if len(s.requests) == 0 {
		return nil, io.EOF
	}
	next := s.requests[0]
	s.requests = s.requests[1:]
	return next, nil
}
func (s *testStream) Send(reply *extproc.ProcessingResponse) error {
	s.replies = append(s.replies, reply)
	return nil
}

func requestHeaders() *extproc.ProcessingRequest {
	return &extproc.ProcessingRequest{
		ProtocolConfig: &extproc.ProtocolConfiguration{
			RequestBodyMode: filter.ProcessingMode_STREAMED, ResponseBodyMode: filter.ProcessingMode_STREAMED,
		},
		Request: &extproc.ProcessingRequest_RequestHeaders{RequestHeaders: &extproc.HttpHeaders{
			Headers: &core.HeaderMap{Headers: []*core.HeaderValue{
				{Key: ":method", RawValue: []byte("POST")},
				{Key: ":authority", RawValue: []byte("api.example.test")},
				{Key: ":scheme", RawValue: []byte("https")},
				{Key: ":path", RawValue: []byte("/?key=omit-me")},
				{Key: "authorization", RawValue: []byte("omit-me")},
				{Key: "x-pod-uid", RawValue: []byte("omit-me")},
			}},
		}},
	}
}

func TestCommitEachPhaseBeforeItsReply(t *testing.T) {
	trailers := &extproc.HttpTrailers{Trailers: &core.HeaderMap{Headers: []*core.HeaderValue{
		{Key: "private", RawValue: []byte("omit-me")},
	}}}
	body := &extproc.HttpBody{Body: []byte{0, 1, 255}}
	stream := &testStream{ctx: t.Context(), requests: []*extproc.ProcessingRequest{
		requestHeaders(),
		{Request: &extproc.ProcessingRequest_RequestBody{RequestBody: body}},
		{Request: &extproc.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extproc.HttpHeaders{
			Headers: &core.HeaderMap{Headers: []*core.HeaderValue{
				{Key: ":status", RawValue: []byte("200")},
				{Key: "set-cookie", RawValue: []byte("omit-me")},
			}},
		}}},
		{Request: &extproc.ProcessingRequest_RequestTrailers{RequestTrailers: trailers}},
		{Request: &extproc.ProcessingRequest_ResponseBody{ResponseBody: body}},
		{Request: &extproc.ProcessingRequest_ResponseTrailers{ResponseTrailers: trailers}},
	}}
	var records []frame
	g := gate{source: binding{PodUID: "bound-pod"}, slots: make(chan struct{}, 1), commit: func(ctx context.Context, f frame) error {
		if _, ok := ctx.Deadline(); !ok || len(stream.replies) != len(records) {
			t.Fatal("unbounded commit or early reply")
		}
		records = append(records, f)
		return nil
	}}
	if err := g.Process(stream); err != nil {
		t.Fatal(err)
	}
	r := stream.replies
	if len(records) != 6 || len(r) != 6 || r[0].GetRequestHeaders() == nil || r[1].GetRequestBody() == nil ||
		r[2].GetResponseHeaders() == nil || r[3].GetRequestTrailers() == nil ||
		r[4].GetResponseBody() == nil || r[5].GetResponseTrailers() == nil {
		t.Fatal("missing or mismatched processing response")
	}
	for i, f := range records {
		if f.ExchangeID == "" || f.ExchangeID != records[0].ExchangeID || f.Sequence != uint64(i+1) ||
			f.Source.PodUID != "bound-pod" || f.EndStream != (i == 3 || i == 5) {
			t.Fatal("lost exchange position, direction boundary or trusted identity")
		}
	}
	wire, err := json.Marshal(records)
	if err != nil || bytes.Contains(wire, []byte("omit-me")) || !bytes.Equal(records[1].Body, body.Body) ||
		!bytes.Equal(records[4].Body, body.Body) {
		t.Fatal("sensitive header leakage or changed body")
	}
}

func TestRejectUnsupportedOrIncompleteStreams(t *testing.T) {
	observation, skipped, pipelined, connect := requestHeaders(), requestHeaders(), requestHeaders(), requestHeaders()
	observation.ObservabilityMode = true
	skipped.ProtocolConfig.ResponseBodyMode = filter.ProcessingMode_NONE
	pipelined.ProtocolConfig.SendBodyWithoutWaitingForHeaderResponse = true
	connect.GetRequestHeaders().Headers.Headers[0].RawValue = []byte("CONNECT")
	empty := requestHeaders()
	empty.GetRequestHeaders().EndOfStream = true
	body := &extproc.ProcessingRequest{Request: &extproc.ProcessingRequest_RequestBody{RequestBody: &extproc.HttpBody{}}}
	for _, tc := range []struct {
		name     string
		requests []*extproc.ProcessingRequest
		accepted int
	}{
		{"observation only", []*extproc.ProcessingRequest{observation}, 0},
		{"unobserved response body", []*extproc.ProcessingRequest{skipped}, 0},
		{"body before header response", []*extproc.ProcessingRequest{pipelined}, 0},
		{"opaque tunnel", []*extproc.ProcessingRequest{connect}, 0},
		{"no headers", []*extproc.ProcessingRequest{body}, 0},
		{"early EOF", []*extproc.ProcessingRequest{requestHeaders()}, 1},
		{"body after end", []*extproc.ProcessingRequest{empty, body}, 1},
		{"repeated handshake", []*extproc.ProcessingRequest{requestHeaders(), requestHeaders()}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := &testStream{ctx: t.Context(), requests: tc.requests}
			saved := 0
			g := gate{slots: make(chan struct{}, 1), commit: func(context.Context, frame) error { saved++; return nil }}
			if status.Code(g.Process(stream)) != codes.FailedPrecondition || saved != tc.accepted || len(stream.replies) != tc.accepted {
				t.Fatal("unexpected success, commit or reply on invalid stream")
			}
		})
	}
}

func TestFailedOrCancelledCommitNeverReleasesFrame(t *testing.T) {
	for _, code := range []codes.Code{codes.Unavailable, codes.Canceled} {
		t.Run(code.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stream := &testStream{ctx: ctx, requests: []*extproc.ProcessingRequest{
				requestHeaders(),
				{Request: &extproc.ProcessingRequest_RequestBody{RequestBody: &extproc.HttpBody{Body: []byte("body")}}},
			}}
			g := gate{slots: make(chan struct{}, 1), commit: func(_ context.Context, f frame) error {
				if f.Sequence == 1 {
					return nil
				}
				if code == codes.Canceled {
					cancel()
					return nil
				}
				return errors.New("no receipt")
			}}
			if err := g.Process(stream); status.Code(err) != code || len(stream.replies) != 1 {
				t.Fatalf("unexpected reply after unconfirmed body: %v", err)
			}
		})
	}
}
