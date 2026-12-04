// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command nyktus runs the Nyktus server.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	embedded "nyktus.org/nyktus/catalog"
	"nyktus.org/nyktus/internal/alerting"
	"nyktus.org/nyktus/internal/auth/oidc"
	"nyktus.org/nyktus/internal/auth/password"
	"nyktus.org/nyktus/internal/auth/secondfactor"
	"nyktus.org/nyktus/internal/auth/session"
	"nyktus.org/nyktus/internal/auth/setup"
	"nyktus.org/nyktus/internal/collector"
	"nyktus.org/nyktus/internal/console"
	nyktusdns "nyktus.org/nyktus/internal/dns"
	"nyktus.org/nyktus/internal/edge"
	"nyktus.org/nyktus/internal/honeypot"
	"nyktus.org/nyktus/internal/incident"
	"nyktus.org/nyktus/internal/platform/buildinfo"
	"nyktus.org/nyktus/internal/platform/config"
	"nyktus.org/nyktus/internal/platform/db"
	"nyktus.org/nyktus/internal/platform/httpx"
	"nyktus.org/nyktus/internal/platform/logging"
	"nyktus.org/nyktus/internal/platform/migrate"
	"nyktus.org/nyktus/internal/platform/smtp"
	"nyktus.org/nyktus/internal/platform/ssrf"
	"nyktus.org/nyktus/internal/trigger"
	"nyktus.org/nyktus/internal/worker"
	"nyktus.org/nyktus/migrations"
	"nyktus.org/nyktus/web"
)

const usage = `Usage: nyktus <command> [flags]

Commands:
  serve         run the server roles
  migrate       apply pending database migrations
  admin         administer accounts when no administrator can sign in
  edge-secret   print a new secret with which a collector fetches from an edge
  version       print the version

Run "nyktus <command> -h" for the flags of a command.
`

// Exit codes. Usage errors are distinguished from runtime failures so that scripts
// can tell a wrong invocation from a failed operation.
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// Restoring the default signal handling on the first signal lets a second one
	// end the process while it is still shutting down gracefully.
	context.AfterFunc(ctx, stop)
	code := run(ctx, os.Args[1:], config.FromEnvironment(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, src config.Source, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return exitUsage
	}

	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "serve":
		err = serve(ctx, rest, src, stdout, stderr)
	case "migrate":
		err = runMigrate(ctx, rest, src, stderr)
	case "admin":
		err = runAdmin(ctx, rest, src, stdout, stderr)
	case "edge-secret":
		err = runEdgeSecret(rest, stdout, stderr)
	case "version":
		_, _ = fmt.Fprintln(stdout, buildinfo.Version())
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}

	var usageErr usageError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, errLogged):
		return exitFailure
	case errors.As(err, &usageErr):
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	default:
		_, _ = fmt.Fprintln(stderr, err)
		return exitFailure
	}
}

// errLogged reports a failure that has already been written to the log. Once the
// logger exists, failures go through it, so that the output stays parseable JSON.
var errLogged = errors.New("failure logged")

func logFailure(ctx context.Context, logger *slog.Logger, command string, err error) error {
	logger.ErrorContext(ctx, "nyktus: command failed", slog.String("command", command), slog.Any("error", err))
	return errLogged
}

type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("unexpected arguments: %v", fs.Args())}
	}
	return nil
}

func serve(ctx context.Context, args []string, src config.Source, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rolesFlag := fs.String("roles", "", "comma-separated roles to run: console, trigger, dns, worker, collector (required)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	roles, err := config.ParseRoles(*rolesFlag)
	if err != nil {
		return usageError{err}
	}

	cfg, err := config.LoadServe(src, roles)
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	logger := logging.New(stderr, cfg.LogLevel)
	logger.InfoContext(ctx, "nyktus: starting",
		slog.String("version", buildinfo.Version()),
		slog.Any("roles", cfg.Roles),
		slog.String("environment", string(cfg.Environment)),
	)

	var runners []role
	if cfg.Has(config.RoleConsole) {
		runners = append(runners, func(ctx context.Context, started func(), allStarted <-chan struct{}) error {
			return serveConsole(ctx, cfg, logger, stdout, started, allStarted)
		})
	}
	// The trigger and the DNS role of an edge record into one buffer, which is
	// served until both have stopped.
	var buffer *edge.Buffer
	var producers sync.WaitGroup
	if cfg.Edge != nil {
		buffer = edge.New(logger, cfg.Edge.BufferBytes)
	}
	producer := func(serve func(context.Context, config.Serve, *slog.Logger, *edge.Buffer, func()) error) {
		producers.Add(1)
		runners = append(runners, func(ctx context.Context, started func(), _ <-chan struct{}) error {
			defer producers.Done()
			return serve(ctx, cfg, logger, buffer, started)
		})
	}
	if cfg.Has(config.RoleTrigger) {
		producer(serveTrigger)
	}
	if cfg.Has(config.RoleDNS) {
		producer(serveDNS)
	}
	if buffer != nil {
		// The certificate and the address of the fetch API are checked before
		// the trigger or the DNS role accepts anything, which nobody could
		// fetch from an edge that then fails to start.
		cert, err := tls.LoadX509KeyPair(cfg.Edge.TLSCertFile, cfg.Edge.TLSKeyFile)
		if err != nil {
			return logFailure(ctx, logger, "serve", fmt.Errorf("edge: %w", err))
		}
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Edge.Addr)
		if err != nil {
			return logFailure(ctx, logger, "serve", fmt.Errorf("edge: %w", err))
		}
		stopped := make(chan struct{})
		go func() {
			producers.Wait()
			close(stopped)
		}()
		runners = append(runners, func(ctx context.Context, started func(), _ <-chan struct{}) error {
			return serveEdge(ctx, logger, buffer, edge.ServeOptions{
				Listener: ln, Certificate: cert, SecretHash: cfg.Edge.SecretHash, Stopped: stopped,
			}, cfg.Edge.BufferBytes, started)
		})
	}
	if cfg.Has(config.RoleWorker) {
		runners = append(runners, func(ctx context.Context, started func(), _ <-chan struct{}) error {
			return serveWorker(ctx, cfg, logger, started)
		})
	}
	if cfg.Has(config.RoleCollector) {
		runners = append(runners, func(ctx context.Context, started func(), _ <-chan struct{}) error {
			return serveCollector(ctx, cfg, logger, started)
		})
	}
	if err := runRoles(ctx, runners); err != nil {
		return logFailure(ctx, logger, "serve", err)
	}
	return nil
}

// role runs a server role until ctx is canceled. It calls started once it
// accepts requests. Steps that must not happen when another role of the process
// fails to start, such as issuing a setup token, wait for allStarted, which is
// closed once every role has started.
type role func(ctx context.Context, started func(), allStarted <-chan struct{}) error

// runRoles runs the roles of the process side by side until ctx is canceled or
// one of them fails. A failed role stops the others, so that a process never
// runs with only part of the roles it was started with. It returns the error of
// the role that failed first; the others fail only because they were stopped.
func runRoles(ctx context.Context, roles []role) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	allStarted := make(chan struct{})
	var (
		mu       sync.Mutex
		pending  = len(roles)
		firstErr error
		wg       sync.WaitGroup
	)
	for _, r := range roles {
		var once sync.Once
		started := func() {
			once.Do(func() {
				mu.Lock()
				defer mu.Unlock()
				if pending--; pending == 0 {
					close(allStarted)
				}
			})
		}
		wg.Go(func() {
			if err := r(ctx, started, allStarted); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				cancel()
			}
		})
	}
	wg.Wait()
	return firstErr
}

func serveConsole(ctx context.Context, cfg config.Serve, logger *slog.Logger, stdout io.Writer, started func(), allStarted <-chan struct{}) error {
	pool, err := db.Open(ctx, cfg.Console.DatabaseURL.Value(), db.Options{})
	if err != nil {
		return fmt.Errorf("console: %w", err)
	}
	defer pool.Close()

	if cfg.Environment != config.Development {
		if err := db.CheckLeastPrivilege(ctx, pool); err != nil {
			return fmt.Errorf("console: %w", err)
		}
	}
	if err := secondfactor.CheckKeys(ctx, pool, cfg.EncryptionKeys); err != nil {
		return fmt.Errorf("console: %w", err)
	}
	if err := honeypot.CheckKeys(ctx, pool, cfg.EncryptionKeys); err != nil {
		return fmt.Errorf("console: %w", err)
	}
	// After a rotation, the first key takes over, so that the old one can go.
	resealed, err := honeypot.Reseal(ctx, pool, cfg.EncryptionKeys)
	if err != nil {
		return fmt.Errorf("console: %w", err)
	}
	if resealed.Done > 0 || resealed.Unreadable > 0 {
		logger.InfoContext(ctx, "console: sealed secrets of honeypots again",
			slog.Int("done", resealed.Done), slog.Int("unreadable", resealed.Unreadable))
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Console.Addr)
	if err != nil {
		return fmt.Errorf("console: %w", err)
	}
	logger.InfoContext(ctx, "console: listening", slog.String("addr", ln.Addr().String()))

	var provider *oidc.Provider
	var groups oidc.Groups
	if c := cfg.Console.OIDC; c != nil {
		provider = oidc.NewProvider(oidc.ProviderConfig{
			Issuer:       c.Issuer,
			ClientID:     c.ClientID,
			ClientSecret: c.ClientSecret.Value(),
			Scopes:       c.Scopes,
			RedirectURL:  cfg.Console.URL + oidc.CallbackPath,
			AllowHTTP:    cfg.Environment == config.Development,
		}, logger)
		groups = oidc.Groups{GroupsClaim: c.GroupsClaim, Admin: c.AdminGroups, User: c.UserGroups, Viewer: c.ViewerGroups}
		// An unreachable provider must not keep the console from starting:
		// administrators sign in with their password in the meantime.
		go provider.Run(ctx)
	}

	setupService := setup.NewService(pool)
	handler, err := console.New(ctx, console.Options{
		Logger: logger,
		DB:     pool,
		Setup:  setupService,
		Hasher: password.NewHasher(),
		Sessions: session.Config{
			IdleTimeout: cfg.Console.SessionIdleTimeout,
			MaxAge:      cfg.Console.SessionMaxAge,
			LocalLogin:  localLogin(cfg.Console.LocalLogin),
		},
		Keys:       cfg.EncryptionKeys,
		ConsoleURL: cfg.Console.URL,
		TriggerURL: cfg.Console.TriggerURL,
		DNSZones:   cfg.Console.DNSZones,
		Outbound: ssrf.New(ssrf.Options{
			AllowedNetworks: cfg.AlertingAllowedNetworks,
			AllowHTTP:       cfg.Environment == config.Development,
		}),
		TrustedProxies: cfg.TrustedProxies,
		OIDC:           provider,
		OIDCGroups:     groups,
		Catalog:        embedded.FS(),
		UI:             web.Dist(),
	})
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("console: %w", err)
	}
	// The setup token is issued only once the console can accept the request that
	// uses it, and every other role of the process has started, so that a start
	// that fails leaves no valid token behind.
	started()
	select {
	case <-allStarted:
	case <-ctx.Done():
		_ = ln.Close()
		return nil
	}
	if err := announceSetup(ctx, setupService, cfg.Console.URL, logger, stdout); err != nil {
		_ = ln.Close()
		return fmt.Errorf("console: %w", err)
	}
	srv := httpx.NewServer(handler, logger)
	if err := httpx.Serve(ctx, srv, ln); err != nil {
		return fmt.Errorf("console: %w", err)
	}
	logger.InfoContext(ctx, "console: stopped")
	return nil
}

// triggerMaxConns bounds the connections of the trigger. Every request of a
// trigger value holds one for a single short statement; a flood of requests
// waits for a free connection instead of exhausting the database.
const triggerMaxConns = 10

// recording is what the trigger records into: the database, or the buffer of an
// edge.
type recording interface {
	trigger.Recorder
	trigger.Reporter
}

// serveTrigger runs the trigger, which records into buffer if it is not nil,
// and otherwise into the database.
func serveTrigger(ctx context.Context, cfg config.Serve, logger *slog.Logger, buffer *edge.Buffer, started func()) error {
	var store recording
	if buffer != nil {
		store = buffer.Trigger()
	} else {
		pool, err := db.Open(ctx, cfg.Trigger.DatabaseURL.Value(), db.Options{MaxConns: triggerMaxConns})
		if err != nil {
			return fmt.Errorf("trigger: %w", err)
		}
		defer pool.Close()

		if cfg.Environment != config.Development {
			if err := db.CheckLeastPrivilege(ctx, pool); err != nil {
				return fmt.Errorf("trigger: %w", err)
			}
			if err := trigger.CheckPrivileges(ctx, pool); err != nil {
				return fmt.Errorf("trigger: %w", err)
			}
		}
		store = trigger.NewStore(pool)
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Trigger.Addr)
	if err != nil {
		return fmt.Errorf("trigger: %w", err)
	}
	logger.InfoContext(ctx, "trigger: listening", slog.String("addr", ln.Addr().String()))

	h := trigger.New(trigger.Options{
		Logger:          logger,
		Recorder:        store,
		Reporter:        store,
		DefaultRedirect: cfg.Trigger.DefaultRedirect,
		TrustedProxies:  cfg.TrustedProxies,
	})
	runCtx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { h.Run(runCtx) })
	started()
	err = httpx.Serve(ctx, httpx.NewServer(h, logger), ln)
	stop()
	wg.Wait()
	if err != nil {
		return fmt.Errorf("trigger: %w", err)
	}
	logger.InfoContext(ctx, "trigger: stopped")
	return nil
}

// edgeRecorders is how many queries the DNS role of an edge moves into the
// buffer at a time. Adding one takes no time that more of them would save.
const edgeRecorders = 2

// serveDNS runs the DNS role, which records into buffer if it is not nil, and
// otherwise into the database.
func serveDNS(ctx context.Context, cfg config.Serve, logger *slog.Logger, buffer *edge.Buffer, started func()) error {
	var recorder nyktusdns.Recorder
	recorders := edgeRecorders
	if buffer != nil {
		recorder = buffer.DNS()
	} else {
		// The DNS role records as many queries at a time as it holds
		// connections, so that no recording waits for one.
		recorders = cfg.DNS.DatabaseMaxConns
		pool, err := db.Open(ctx, cfg.DNS.DatabaseURL.Value(), db.Options{MaxConns: int32(recorders)}) //nolint:gosec // The configuration bounds it to 100.
		if err != nil {
			return fmt.Errorf("dns: %w", err)
		}
		defer pool.Close()

		if cfg.Environment != config.Development {
			if err := db.CheckLeastPrivilege(ctx, pool); err != nil {
				return fmt.Errorf("dns: %w", err)
			}
			if err := nyktusdns.CheckPrivileges(ctx, pool); err != nil {
				return fmt.Errorf("dns: %w", err)
			}
		}
		recorder = nyktusdns.NewStore(pool)
	}

	lc := net.ListenConfig{}
	pc, err := lc.ListenPacket(ctx, "udp", cfg.DNS.Addr)
	if err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	ln, err := lc.Listen(ctx, "tcp", cfg.DNS.Addr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("dns: %w", err)
	}
	logger.InfoContext(ctx, "dns: listening",
		slog.String("udp_addr", pc.LocalAddr().String()), slog.String("tcp_addr", ln.Addr().String()))

	h := nyktusdns.New(nyktusdns.Options{
		Logger:      logger,
		Recorder:    recorder,
		Zones:       cfg.DNS.Zones,
		Nameservers: cfg.DNS.Nameservers,
		AnswerIPv4:  cfg.DNS.AnswerIPv4,
		AnswerIPv6:  cfg.DNS.AnswerIPv6,
		TTL:         cfg.DNS.TTL,
		Recorders:   recorders,
		// The serial changes with every start, as with a zone that is edited;
		// a constant would be the same in every installation.
		Serial: uint32(time.Now().Unix()), //nolint:gosec // The serial wraps around by design (RFC 1982).
	})
	runCtx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { h.Run(runCtx) })
	err = nyktusdns.Serve(ctx, h, pc, ln, started)
	stop()
	wg.Wait()
	if err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	logger.InfoContext(ctx, "dns: stopped")
	return nil
}

// serveEdge serves the buffer of an edge to the collector until ctx is canceled
// and the roles that record into it have stopped.
func serveEdge(ctx context.Context, logger *slog.Logger, buffer *edge.Buffer, o edge.ServeOptions, bufferBytes int, started func()) error {
	logger.InfoContext(ctx, "edge: listening", slog.String("addr", o.Listener.Addr().String()),
		slog.Int("buffer_bytes", bufferBytes))

	// The log of the buffer ends after the last fetch.
	runCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	var wg sync.WaitGroup
	wg.Go(func() { buffer.Run(runCtx) })
	started()
	err := buffer.Serve(ctx, o)
	stop()
	wg.Wait()
	if err != nil {
		return fmt.Errorf("edge: %w", err)
	}
	logger.InfoContext(ctx, "edge: stopped")
	return nil
}

// serveCollector fetches what the edges buffered and records it until ctx is
// canceled.
func serveCollector(ctx context.Context, cfg config.Serve, logger *slog.Logger, started func()) error {
	c := cfg.Collector
	// Each edge holds one connection while it records.
	pool, err := db.Open(ctx, c.DatabaseURL.Value(), db.Options{MaxConns: int32(len(c.Edges))}) //nolint:gosec // The configuration bounds the edges to 32.
	if err != nil {
		return fmt.Errorf("collector: %w", err)
	}
	defer pool.Close()

	if cfg.Environment != config.Development {
		if err := db.CheckLeastPrivilege(ctx, pool); err != nil {
			return fmt.Errorf("collector: %w", err)
		}
		if err := collector.CheckPrivileges(ctx, pool); err != nil {
			return fmt.Errorf("collector: %w", err)
		}
	}

	edges := make([]collector.Edge, len(c.Edges))
	names := make([]string, len(c.Edges))
	for i, e := range c.Edges {
		edges[i] = collector.Edge{Name: e.Name, URL: e.URL}
		names[i] = e.Name
	}
	col := collector.New(collector.Options{
		Logger: logger, DB: pool, Edges: edges, Secret: c.Secret.Value(), RootCAs: c.RootCAs,
	})
	// An edge that is not reached does not keep the collector from starting,
	// but a database that does not take its places does.
	if err := col.Register(ctx); err != nil {
		return fmt.Errorf("collector: %w", err)
	}
	logger.InfoContext(ctx, "collector: started", slog.Any("edges", names))
	started()
	col.Run(ctx)
	logger.InfoContext(ctx, "collector: stopped")
	return nil
}

// runEdgeSecret prints a new secret for the collector and the hash of it for
// the edges, as settings of both.
func runEdgeSecret(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("edge-secret", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	secret, hash := edge.NewSecret()
	if _, err := fmt.Fprintf(stdout, "NYKTUS_COLLECTOR_EDGE_SECRET=%s\nNYKTUS_EDGE_SECRET_HASH=%x\n", secret, hash); err != nil {
		return fmt.Errorf("write edge secret: %w", err)
	}
	return nil
}

// Timing of the worker. A job holds a transaction, so it is bounded; the
// interval is short enough that an alert waits a second at most for an idle
// worker, and the backoff keeps an unreachable database from filling the log.
const (
	workerPollInterval = time.Second
	workerMaxBackoff   = 30 * time.Second
	workerJobTimeout   = 10 * time.Second
	// deliveryJobTimeout bounds a delivery: claiming it, a request of at most
	// ssrf.RequestTimeout or a conversation with the SMTP server, which it
	// ends before the client's own bound, and recording its outcome.
	deliveryJobTimeout = 20 * time.Second
	// Periodic tasks are due every few minutes at most, so the worker looks
	// for them less often. A run removes rows in batches and is cut short
	// after periodicJobTimeout; the next run continues within a minute.
	periodicPollInterval = 30 * time.Second
	periodicMaxBackoff   = 5 * time.Minute
	periodicJobTimeout   = 10 * time.Minute
)

// periodicTasks returns the periodic tasks of the worker, one for every row of
// periodic_tasks.
func periodicTasks(logger *slog.Logger, q db.Querier, cfg config.Worker) []worker.Task {
	return []worker.Task{
		worker.DeleteExpiredSignInData(q),
		worker.DeleteExpiredAuditEntries(q, cfg.AuditRetentionDays),
		worker.DeleteExpiredIncidentData(q, cfg.EventRetentionDays),
		incident.CloseInactive(logger, q, cfg.AutoCloseDays),
	}
}

func serveWorker(ctx context.Context, cfg config.Serve, logger *slog.Logger, started func()) error {
	// Every job in progress holds one connection; a delivery holds it only
	// while it claims and records an attempt. Periodic tasks run one at a
	// time.
	conns := int32(cfg.Worker.Concurrency + cfg.Worker.DeliveryConcurrency + 1) //nolint:gosec // The configuration bounds both to 32.
	pool, err := db.Open(ctx, cfg.Worker.DatabaseURL.Value(), db.Options{MaxConns: conns})
	if err != nil {
		return fmt.Errorf("worker: %w", err)
	}
	defer pool.Close()

	if cfg.Environment != config.Development {
		if err := db.CheckLeastPrivilege(ctx, pool); err != nil {
			return fmt.Errorf("worker: %w", err)
		}
		if err := worker.CheckPrivileges(ctx, pool); err != nil {
			return fmt.Errorf("worker: %w", err)
		}
	}

	if err := alerting.CheckKeys(ctx, pool, cfg.EncryptionKeys); err != nil {
		return fmt.Errorf("worker: %w", err)
	}

	events := worker.New(worker.Options{
		Logger:       logger,
		Queue:        incident.NewProcessor(incident.NewStore(pool), logger),
		Concurrency:  cfg.Worker.Concurrency,
		PollInterval: workerPollInterval,
		MaxBackoff:   workerMaxBackoff,
		JobTimeout:   workerJobTimeout,
	})
	// Alerts are delivered by a queue of their own, so that a slow receiver
	// never holds up the correlation of events.
	guard := ssrf.New(ssrf.Options{
		AllowedNetworks: cfg.AlertingAllowedNetworks,
		AllowHTTP:       cfg.Environment == config.Development,
	})
	mail := mailClient(cfg.Worker.SMTP)
	if mail == nil {
		// A channel of the type email can be created without an SMTP
		// server, because the console does not know the configuration of the
		// worker; its deliveries are dead.
		n, err := alerting.CountEnabled(ctx, pool, alerting.TypeEmail)
		if err != nil {
			return fmt.Errorf("worker: %w", err)
		}
		if n > 0 {
			logger.WarnContext(ctx, "worker: email channels without smtp server", slog.Int("channels", n))
		}
	}
	deliveries := worker.New(worker.Options{
		Logger: logger,
		Queue: alerting.NewDeliverer(alerting.DelivererOptions{
			Logger: logger, DB: pool, Keys: cfg.EncryptionKeys, Client: guard.Client(), ConsoleURL: cfg.Worker.ConsoleURL,
			Mail: mail,
		}),
		Concurrency:  cfg.Worker.DeliveryConcurrency,
		PollInterval: workerPollInterval,
		MaxBackoff:   workerMaxBackoff,
		JobTimeout:   deliveryJobTimeout,
	})
	periodic := worker.New(worker.Options{
		Logger:       logger,
		Queue:        worker.NewPeriodic(logger, pool, periodicTasks(logger, pool, cfg.Worker)),
		Concurrency:  1,
		PollInterval: periodicPollInterval,
		MaxBackoff:   periodicMaxBackoff,
		JobTimeout:   periodicJobTimeout,
	})
	logger.InfoContext(ctx, "worker: started", slog.Int("concurrency", cfg.Worker.Concurrency),
		slog.Int("delivery_concurrency", cfg.Worker.DeliveryConcurrency),
		slog.Int("audit_retention_days", cfg.Worker.AuditRetentionDays),
		slog.Int("event_retention_days", cfg.Worker.EventRetentionDays),
		slog.Int("incident_auto_close_days", cfg.Worker.AutoCloseDays), slog.Bool("smtp", mail != nil))
	started()
	var wg sync.WaitGroup
	wg.Go(func() { events.Run(ctx) })
	wg.Go(func() { deliveries.Run(ctx) })
	wg.Go(func() { periodic.Run(ctx) })
	wg.Wait()
	logger.InfoContext(ctx, "worker: stopped")
	return nil
}

// mailClient returns the client of the SMTP server c, or nil if none is
// configured. It greets the server with the name of the host, or with
// "localhost", as net/smtp does, if the host has none.
func mailClient(c *config.SMTP) *smtp.Client {
	if c == nil {
		return nil
	}
	helo, err := os.Hostname()
	if err != nil || helo == "" {
		helo = "localhost"
	}
	return smtp.New(smtp.Options{
		Host: c.Host, Port: c.Port, TLS: c.TLS, Username: c.Username, Password: c.Password.Value(), From: c.From,
		HeloName: helo,
	})
}

// announceSetup issues a setup token while no administrator exists and writes the
// setup URL to stdout. The token is a secret, so it is kept out of the log, which
// goes to stderr; the log only records that the setup is pending.
func announceSetup(ctx context.Context, svc *setup.Service, consoleURL string, logger *slog.Logger, stdout io.Writer) error {
	t, ok, err := svc.Issue(ctx)
	if err != nil || !ok {
		return err
	}
	if err := setup.WriteInstructions(stdout, consoleURL, t); err != nil {
		return fmt.Errorf("write setup instructions: %w", err)
	}
	logger.InfoContext(ctx, "console: setup pending", slog.Any("token", t))
	return nil
}

func localLogin(l config.LocalLogin) session.LocalLogin {
	switch l {
	case config.LocalLoginAdmins:
		return session.LocalLoginAdmins
	case config.LocalLoginOff:
		return session.LocalLoginOff
	default:
		return session.LocalLoginAll
	}
}

func runMigrate(ctx context.Context, args []string, src config.Source, stderr io.Writer) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	cfg, err := config.LoadMigrate(src)
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	logger := logging.New(stderr, cfg.LogLevel)

	if err := applyMigrations(ctx, cfg, logger); err != nil {
		return logFailure(ctx, logger, "migrate", err)
	}
	return nil
}

func applyMigrations(ctx context.Context, cfg config.Migrate, logger *slog.Logger) error {
	all, err := migrate.Load(migrations.FS)
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL.Value(), db.Options{MaxConns: 1})
	if err != nil {
		return err
	}
	defer pool.Close()

	n, err := migrate.Apply(ctx, pool, all, logger)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "migrate: done", slog.Int("applied", n), slog.Int("total", len(all)))
	return nil
}
