package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
)

type configuration struct {
	SchemaVersion     int      `json:"schema_version"`
	Source            binding  `json:"source"`
	InventoryRevision string   `json:"inventory_revision,omitempty"`
	Brokers           []string `json:"brokers"`
	KafkaClusterID    string   `json:"kafka_cluster_id"`
	TopicID           string   `json:"topic_id"`
}

var (
	id        = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)
	digest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	namespace = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

func load(directory string) (configuration, error) {
	var cfg configuration
	file, err := os.Open(filepath.Join(directory, "binding.json"))
	if err != nil {
		return cfg, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil || len(data) > 16384 {
		return cfg, errors.New("inspection binding unreadable or too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(any)) != io.EOF || cfg.SchemaVersion != 1 {
		return cfg, errors.New("invalid inspection binding or schema version")
	}
	s := cfg.Source
	topicID, err := base64.RawURLEncoding.Strict().DecodeString(cfg.TopicID)
	if err != nil || len(topicID) != 16 ||
		!id.MatchString(cfg.KafkaClusterID) || len(cfg.Brokers) == 0 || len(cfg.Brokers) > 16 {
		return cfg, errors.New("missing or invalid inspection source or broker identity")
	}
	if cfg.InventoryRevision != "" {
		if !digest.MatchString(cfg.InventoryRevision) || !s.same(binding{}) {
			return cfg, errors.New("node mode requires a revision and forbids a static binding")
		}
	} else if !id.MatchString(s.ClusterUID) || !id.MatchString(s.NodeUID) || !id.MatchString(s.PodUID) ||
		!namespace.MatchString(s.Namespace) || !digest.MatchString(s.SandboxID) || !digest.MatchString(s.PolicyRevision) {
		return cfg, errors.New("invalid standalone inspection binding")
	}
	for _, broker := range cfg.Brokers {
		host, port, err := net.SplitHostPort(broker)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || portErr != nil || number == 0 {
			return cfg, errors.New("expected explicit signal broker host:port")
		}
	}
	return cfg, nil
}

func privateDirectory(directory string) (os.FileInfo, error) {
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("inspection directories must be private, owned and mode 0700")
	}
	return info, nil
}

func listen(directory string) (net.Listener, error) {
	path := filepath.Join(directory, "inspection.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func run(ctx context.Context, directory, sockets string) error {
	mount, err := privateDirectory(directory)
	if err != nil {
		return err
	}
	shared, err := privateDirectory(sockets)
	if err != nil {
		return err
	}
	if os.SameFile(mount, shared) {
		return errors.New("keep broker credentials outside the Envoy socket directory")
	}
	return serve(ctx, directory, sockets, nil)
}

const nodeSockets = "/inspection-sockets"

func runNode(ctx context.Context, check bool) error {
	node, revision := os.Getenv("NODE_NAME"), os.Getenv("SJ_INSPECTION_REVISION")
	if node == "" || !digest.MatchString(revision) {
		return errors.New("missing managed node binding")
	}
	index := &registry{path: "/identities/bindings.json", node: node, revision: revision}
	path := filepath.Join(nodeSockets, "inspection.sock")
	if check {
		if _, err := index.lookup(""); err != nil {
			return err
		}
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			return err
		}
		return conn.Close()
	}
	if err := os.Chmod(nodeSockets, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(nodeSockets, "gate.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another gate owns this node")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("refusing to replace unowned inspection socket")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return serve(ctx, "/broker", nodeSockets, index)
}

func serve(ctx context.Context, directory, sockets string, index *registry) error {
	cfg, err := load(directory)
	if err != nil {
		return err
	}
	if (index == nil) != (cfg.InventoryRevision == "") || (index != nil && cfg.InventoryRevision != index.revision) {
		return errors.New("gate mode or inventory revision mismatch")
	}
	client, err := brokerClient(directory, cfg.Brokers)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := checkBroker(ctx, client, cfg); err != nil {
		return err
	}
	listener, err := listen(sockets)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := grpc.NewServer(grpc.MaxRecvMsgSize(maxFrame), grpc.MaxConcurrentStreams(maxStreams))
	extproc.RegisterExternalProcessorServer(server, &gate{
		source: cfg.Source, registry: index, slots: make(chan struct{}, maxStreams),
		commit: func(ctx context.Context, f frame) error { return publish(ctx, client, f) },
	})
	defer server.Stop()
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-ticker.C:
			if err := checkBroker(ctx, client, cfg); err != nil {
				return err
			}
		}
	}
}

func main() {
	config := flag.String("config-dir", "", "Private binding and broker mTLS mount")
	sockets := flag.String("socket-dir", "", "Private directory shared with the bound Envoy route")
	node := flag.Bool("managed-node", false, "Use the fixed node-local CRI inventory and mounted broker identity")
	check := flag.Bool("check", false, "Verify managed gate socket and inventory freshness")
	acknowledge := flag.Bool("acknowledge-sensitive", false, "Allow sensitive HTTP bodies on the restricted signal topic")
	flag.Parse()
	if flag.NArg() != 0 || (*node && (*config != "" || *sockets != "")) ||
		(!*node && (*check || !filepath.IsAbs(*config) || !filepath.IsAbs(*sockets))) ||
		(!*check && !*acknowledge) {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	if *node {
		err = runNode(ctx, *check)
	} else {
		err = run(ctx, *config, *sockets)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Inspection gate failed:", err)
		os.Exit(1)
	}
}
