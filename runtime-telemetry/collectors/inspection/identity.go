package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type inventory struct {
	Version    int                `json:"schema_version"`
	Node       string             `json:"node"`
	NodeUID    string             `json:"node_uid"`
	ClusterUID string             `json:"cluster_uid"`
	Revision   string             `json:"policy_revision"`
	Observed   int64              `json:"observed_ns"`
	Pods       map[string]binding `json:"pods"`
}

type registry struct {
	path, node, revision string
	mu                   sync.Mutex
	file                 os.FileInfo
	snapshot             inventory
}

var pendingRefresh = errors.New("waiting for a newer CRI inventory")

// A recent but pre-request inventory could still describe the previous user of an IP.
// Require the same binding on a scan begun after the first header arrived.
func (r *registry) confirm(ctx context.Context, ip string, before binding, since int64) error {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		current, err := r.lookupAfter(ip, since)
		if err != pendingRefresh {
			if err != nil || !before.same(current) {
				return errors.New("sandbox changed before inspection")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (r *registry) lookup(ip string) (binding, error) {
	return r.lookupAfter(ip, 0)
}

// The installer replaces the entire map atomically. Never reuse an old map on read failure.
func (r *registry) lookupAfter(ip string, since int64) (binding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	invalid := errors.New("missing, stale or mismatched node inventory")
	info, err := os.Lstat(r.path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 2<<20 {
		return binding{}, invalid
	}
	if r.file == nil || !os.SameFile(info, r.file) || !info.ModTime().Equal(r.file.ModTime()) {
		f, err := os.Open(r.path)
		if err != nil {
			return binding{}, invalid
		}
		defer f.Close()
		var current inventory
		d := json.NewDecoder(io.LimitReader(f, (2<<20)+1))
		d.DisallowUnknownFields()
		if d.Decode(&current) != nil || d.Decode(new(any)) != io.EOF || current.Version != 1 ||
			current.Node != r.node || !id.MatchString(current.NodeUID) || !id.MatchString(current.ClusterUID) ||
			current.Revision != r.revision || current.Pods == nil {
			return binding{}, invalid
		}
		r.snapshot, r.file = current, info
	}
	age := time.Since(time.Unix(0, r.snapshot.Observed))
	if age < 0 || age > 5*time.Second {
		return binding{}, invalid
	}
	if r.snapshot.Observed < since {
		return binding{}, pendingRefresh
	}
	if ip == "" { // Readiness checks need a fresh inventory but not an active workload.
		return binding{}, nil
	}
	b, ok := r.snapshot.Pods[ip]
	if !ok || !namespace.MatchString(b.Namespace) || b.Pod == "" || !id.MatchString(b.PodUID) ||
		!digest.MatchString(b.SandboxID) || len(b.Containers) == 0 {
		return binding{}, invalid
	}
	for name, cid := range b.Containers {
		if !namespace.MatchString(name) || !digest.MatchString(cid) {
			return binding{}, invalid
		}
	}
	b.ClusterUID, b.NodeUID, b.PolicyRevision = r.snapshot.ClusterUID, r.snapshot.NodeUID, r.revision
	return b, nil
}

func (f *frame) connection(r *extproc.ProcessingRequest) error {
	fields := r.GetAttributes()["envoy.filters.http.ext_proc"].GetFields()
	f.ServerName = fields["connection.requested_server_name"].GetStringValue()
	f.TLSVersion = fields["connection.tls_version"].GetStringValue()
	invalid := status.Error(codes.FailedPrecondition, "inconsistent TLS and HTTP authorities")
	if f.Headers[":scheme"] == "https" {
		if f.TLSVersion == "" || f.ServerName == "" || f.ServerName != strings.TrimSuffix(f.Headers[":authority"], ":443") {
			return invalid
		}
	} else if f.ServerName != "" || f.TLSVersion != "" {
		return invalid
	}
	return nil
}

func downstream(r *extproc.ProcessingRequest) (string, error) {
	fields := r.GetAttributes()["envoy.filters.http.ext_proc"].GetFields()
	address := fields["source.address"].GetStringValue()
	if peer, err := netip.ParseAddrPort(address); err == nil {
		address = peer.Addr().String()
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() {
		return "", status.Error(codes.FailedPrecondition, "invalid downstream connection address")
	}
	return ip.String(), nil
}
