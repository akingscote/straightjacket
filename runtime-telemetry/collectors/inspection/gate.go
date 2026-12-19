// The inspection gate is a separate ext_proc service, not a mode of the lease-based observer.
package main

import (
	"context"
	"crypto/rand"
	"io"
	"maps"
	"regexp"
	"strings"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filter "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxStreams = 64
	maxFrame   = 256 << 10
	ackTimeout = 2 * time.Second
)

// Supplied either by the standalone operator or the node's verified CRI inventory.
type binding struct {
	ClusterUID     string            `json:"cluster_uid"`
	NodeUID        string            `json:"node_uid"`
	Namespace      string            `json:"namespace"`
	Pod            string            `json:"pod,omitempty"`
	PodUID         string            `json:"pod_uid"`
	SandboxID      string            `json:"sandbox_id"`
	PolicyRevision string            `json:"policy_revision"`
	Containers     map[string]string `json:"containers,omitempty"`
}

func (b binding) same(other binding) bool {
	return b.ClusterUID == other.ClusterUID && b.NodeUID == other.NodeUID &&
		b.Namespace == other.Namespace && b.Pod == other.Pod && b.PodUID == other.PodUID &&
		b.SandboxID == other.SandboxID && b.PolicyRevision == other.PolicyRevision &&
		maps.Equal(b.Containers, other.Containers)
}

type frame struct {
	SchemaVersion int               `json:"schema_version"`
	Source        binding           `json:"source"`
	ExchangeID    string            `json:"exchange_id"`
	Sequence      uint64            `json:"sequence,string"`
	ObservedNS    int64             `json:"observed_time_ns,string"`
	Phase         string            `json:"phase"`
	Scheme        string            `json:"scheme,omitempty"`
	TLSVersion    string            `json:"tls_version,omitempty"`
	ServerName    string            `json:"server_name,omitempty"`
	EndStream     bool              `json:"end_stream"`
	Headers       map[string]string `json:"headers,omitempty"`
	Omitted       int               `json:"omitted_headers,omitempty"`
	Body          []byte            `json:"body,omitempty"`
}

type gate struct {
	extproc.UnimplementedExternalProcessorServer
	source   binding
	registry *registry
	slots    chan struct{}
	commit   func(context.Context, frame) error
}

func (g *gate) Process(stream extproc.ExternalProcessor_ProcessServer) error {
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		return status.Error(codes.ResourceExhausted, "inspection capacity exhausted")
	}
	exchange := rand.Text()
	var state exchangeState
	var address, scheme string
	source := g.source
	for sequence := uint64(1); ; sequence++ {
		request, err := stream.Recv()
		if err == io.EOF {
			// A successful early close tells Envoy it may skip all remaining processing.
			if state.request != ended || state.response != ended {
				return status.Error(codes.FailedPrecondition, "incomplete HTTP exchange")
			}
			return nil
		}
		if err != nil {
			return status.Error(codes.Unavailable, "inspection stream interrupted")
		}
		f := frame{
			SchemaVersion: 1, Source: source, ExchangeID: exchange,
			Sequence: sequence, ObservedNS: time.Now().UnixNano(),
		}
		reply, err := state.accept(request, &f)
		if err != nil {
			return err
		}
		if sequence == 1 {
			scheme = f.Headers[":scheme"]
			if g.registry != nil || request.GetAttributes() != nil {
				if err := f.connection(request); err != nil {
					return err
				}
			}
		}
		f.Scheme = scheme
		if g.registry != nil {
			if sequence == 1 {
				address, err = downstream(request)
				if err != nil {
					return err
				}
			}
			current, err := g.registry.lookup(address)
			if err != nil || (sequence != 1 && !current.same(source)) {
				return status.Error(codes.FailedPrecondition, "sandbox identity unavailable or changed")
			}
			if sequence == 1 && g.registry.confirm(stream.Context(), address, current, f.ObservedNS) != nil {
				return status.Error(codes.FailedPrecondition, "sandbox identity refresh not confirmed")
			}
			source, f.Source = current, current
		}
		ctx, cancel := context.WithTimeout(stream.Context(), ackTimeout)
		err = g.commit(ctx, f)
		expired := ctx.Err()
		cancel()
		if expired != nil {
			return status.FromContextError(expired).Err()
		}
		if err != nil {
			return status.Error(codes.Unavailable, "inspection commit not confirmed")
		}
		if g.registry != nil {
			current, err := g.registry.lookup(address)
			if err != nil || !current.same(source) {
				return status.Error(codes.FailedPrecondition, "sandbox changed during commit")
			}
		}
		if err := stream.Send(reply); err != nil {
			return status.Error(codes.Unavailable, "inspection response delivery failed")
		}
	}
}

type phase int

const (
	awaitingHeaders phase = iota
	streaming
	ended
)

// An upstream response may start before the last request body frame.
type exchangeState struct {
	request, response phase
}

func (s *exchangeState) accept(r *extproc.ProcessingRequest, f *frame) (*extproc.ProcessingResponse, error) {
	invalid := status.Error(codes.FailedPrecondition, "invalid inspection frame or ordering")
	if r.GetObservabilityMode() {
		return nil, status.Error(codes.FailedPrecondition, "non-blocking observation is unsupported")
	}
	if s.request == awaitingHeaders {
		cfg := r.GetProtocolConfig()
		if r.GetRequestHeaders() == nil || cfg.GetRequestBodyMode() != filter.ProcessingMode_STREAMED ||
			cfg.GetResponseBodyMode() != filter.ProcessingMode_STREAMED || cfg.GetSendBodyWithoutWaitingForHeaderResponse() {
			return nil, status.Error(codes.FailedPrecondition, "expected blocking streamed HTTP inspection")
		}
	} else if r.GetProtocolConfig() != nil {
		return nil, invalid
	}
	reply := &extproc.ProcessingResponse{}
	var side *phase
	var headers *extproc.HttpHeaders
	var body *extproc.HttpBody
	var trailers *extproc.HttpTrailers
	switch part := r.GetRequest().(type) {
	case *extproc.ProcessingRequest_RequestHeaders:
		f.Phase, side, headers = "request_headers", &s.request, part.RequestHeaders
		reply.Response = &extproc.ProcessingResponse_RequestHeaders{RequestHeaders: &extproc.HeadersResponse{}}
	case *extproc.ProcessingRequest_ResponseHeaders:
		f.Phase, side, headers = "response_headers", &s.response, part.ResponseHeaders
		reply.Response = &extproc.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extproc.HeadersResponse{}}
	case *extproc.ProcessingRequest_RequestBody:
		f.Phase, side, body = "request_body", &s.request, part.RequestBody
		reply.Response = &extproc.ProcessingResponse_RequestBody{RequestBody: &extproc.BodyResponse{}}
	case *extproc.ProcessingRequest_ResponseBody:
		f.Phase, side, body = "response_body", &s.response, part.ResponseBody
		reply.Response = &extproc.ProcessingResponse_ResponseBody{ResponseBody: &extproc.BodyResponse{}}
	case *extproc.ProcessingRequest_RequestTrailers:
		f.Phase, side, trailers = "request_trailers", &s.request, part.RequestTrailers
		reply.Response = &extproc.ProcessingResponse_RequestTrailers{RequestTrailers: &extproc.TrailersResponse{}}
	case *extproc.ProcessingRequest_ResponseTrailers:
		f.Phase, side, trailers = "response_trailers", &s.response, part.ResponseTrailers
		reply.Response = &extproc.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extproc.TrailersResponse{}}
	default:
		return nil, invalid
	}
	switch {
	case headers != nil && *side == awaitingHeaders:
		if !f.projectHeaders(headers.Headers) {
			return nil, invalid
		}
		f.EndStream = headers.EndOfStream
	case body != nil && *side == streaming:
		f.Body, f.EndStream = body.Body, body.EndOfStream
	case trailers != nil && trailers.Trailers != nil && *side == streaming:
		f.Omitted, f.EndStream = len(trailers.Trailers.Headers), true
	default:
		return nil, invalid
	}
	*side = streaming
	if f.EndStream {
		*side = ended
	}
	return reply, nil
}

var (
	method    = regexp.MustCompile(`^[A-Z]{1,32}$`)
	authority = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(:[0-9]{1,5})?$`)
	httpCode  = regexp.MustCompile(`^[2-5][0-9]{2}$`)
)

// Never copy the entire ProcessingRequest: it can include credentials, URLs and filter metadata.
func (f *frame) projectHeaders(headers *core.HeaderMap) bool {
	f.Headers = make(map[string]string)
	for _, header := range headers.GetHeaders() {
		key := strings.ToLower(header.GetKey())
		switch key {
		case ":protocol", "upgrade":
			return false
		case ":method", ":authority", ":scheme", ":status":
			if _, duplicate := f.Headers[key]; duplicate || header.Value != "" {
				return false
			}
			f.Headers[key] = string(header.RawValue)
		default:
			f.Omitted++
		}
	}
	if f.Phase == "response_headers" {
		return len(f.Headers) == 1 && httpCode.MatchString(f.Headers[":status"])
	}
	return len(f.Headers) == 3 && method.MatchString(f.Headers[":method"]) && f.Headers[":method"] != "CONNECT" &&
		(f.Headers[":scheme"] == "https" || f.Headers[":scheme"] == "http") &&
		len(f.Headers[":authority"]) <= 259 && authority.MatchString(f.Headers[":authority"])
}
