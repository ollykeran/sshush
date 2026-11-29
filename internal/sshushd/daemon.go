package sshushd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	goruntime "runtime"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/bridge"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/cygsock"
	"github.com/ollykeran/sshush/internal/hostrules"
	"github.com/ollykeran/sshush/internal/hvsock"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/keymeta"
	"github.com/ollykeran/sshush/internal/pageant"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/readypipe"
	"github.com/ollykeran/sshush/internal/server"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/version"
	"github.com/ollykeran/sshush/internal/winhello"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// RunAgent runs the agent in the current process: loads keys and serves on the socket
// until ctx is done. Does not detach or write a pidfile. Use for in-process (e.g. subshell) mode.
// If vaultPath is non-empty, uses the vault at that path (starts locked; use sshush unlock).
func RunAgent(ctx context.Context, socketPath string, keyPaths []string, vaultPath string) error {
	absSocket, err := transport.Abs(socketPath)
	if err != nil {
		return fmt.Errorf("socket path: %w", err)
	}
	// The socket file is this process's to delete only once it is the one
	// listening there: an agent that was refused because another already answers
	// would otherwise take the live agent's socket away on its way out.
	listening := false
	defer func() {
		if listening {
			transport.Remove(absSocket)
		}
	}()
	var ext sshagent.ExtendedAgent
	if vaultPath != "" {
		resolved := vault.ResolveToFile(vaultPath)
		if _, err := os.Stat(resolved); err != nil && os.IsNotExist(err) {
			// Vault file missing; fall back to key_paths
			ext = agent.NewKeysAgent(keyPaths, agent.EncryptedPrompt, os.Stderr)
		} else {
			store, err := vault.Open(resolved)
			if err != nil {
				return fmt.Errorf("vault: %w", err)
			}
			ext = vault.NewVaultAgent(store)
		}
	} else {
		ext = agent.NewKeysAgent(keyPaths, agent.EncryptedPrompt, os.Stderr)
	}
	os.Setenv("SSH_AUTH_SOCK", absSocket)
	return agent.ListenAndServe(ctx, absSocket, ext, agent.WithReady(func() { listening = true }))
}

// RunDaemonOnly runs the agent daemon in the current process: detaches from terminal,
// loads keys (or uses vault when vaultPath is set), and serves on the socket.
// Call only from the sshushd binary.
//
// The pidfile is written once this process is the one listening on the socket,
// and it and the socket are removed on exit only in that case. A daemon that
// finds another already answering there returns an error and leaves both alone:
// they belong to the daemon that is running.
// ready, if non-nil, is signaled once the socket is accepting connections and
// the pidfile exists.
func RunDaemonOnly(cfg config.Config, pidFilePath string, ready *readypipe.Child) error {
	if err := agentDaemonSupported(cfg); err != nil {
		return err
	}
	absSocket, err := transport.Abs(cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("socket path: %w", err)
	}
	socketPath := absSocket
	if err := detachProcess(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, release := withStopRequest(ctx)
	defer release()

	// Set by listening, below, which runs on this goroutine: no locking needed.
	var (
		ownsSocket  bool
		ownsPidFile bool
		pidFileErr  error
	)
	defer func() {
		if ownsPidFile {
			_ = os.Remove(pidFilePath)
		}
		if ownsSocket {
			transport.Remove(socketPath)
		}
	}()
	// listening runs once the socket is this daemon's. Only then is the pidfile
	// written: before that, another daemon may be the one answering, and its
	// pidfile is what `sshush stop` reads to find it. The parent is told last,
	// because `sshush start` may read the pidfile as soon as it hears.
	listening := func() {
		ownsSocket = true
		if pidFilePath != "" {
			if err := writePidFile(pidFilePath); err != nil {
				// Stop serving: a daemon nobody can find to stop is worse than none.
				pidFileErr = err
				stop()
				return
			}
			ownsPidFile = true
		}
		ready.Ready()
	}

	var handle func(net.Conn)
	var pageantDone <-chan struct{} // closed once the Pageant pipe has stopped, if it was started
	var cygwinDone <-chan struct{}  // closed once the Cygwin socket has stopped, if it was started
	var hvDone <-chan struct{}      // the same, for the Hyper-V socket
	if cfg.RelaysToWindows() {
		// No keyring here at all: every connection goes to the agent on Windows.
		windows, err := bridge.Find(cfg.WindowsSSHush)
		if err != nil {
			return err
		}
		windows.Transport = cfg.WindowsTransport
		windows.Warn = func(what string) { fmt.Fprintln(os.Stderr, "sshushd: "+what) }
		defer windows.Close()
		onSocket := listening
		listening = func() {
			// Not before the socket is this daemon's: the file is beside it.
			windows.SetStatusFile(bridge.StatusPath(socketPath))
			onSocket()
		}
		handle = func(conn net.Conn) { windows.Serve(ctx, conn) }
	} else {
		var ext sshagent.ExtendedAgent
		hub := agent.NewHub()
		defer context.AfterFunc(ctx, hub.Close)()
		sink, closeLog := openAgentLog(cfg, hub)
		defer closeLog()
		if vp := cfg.VaultPathForAgent(); vp != "" {
			resolved := vault.ResolveToFile(vp)
			if _, err := os.Stat(resolved); err != nil && os.IsNotExist(err) {
				ext = agent.NewKeysAgentWithLifetime(cfg.KeyPaths, cfg.EncryptedKeys, cfg.DefaultLifetime, os.Stderr)
			} else {
				store, err := vault.Open(resolved)
				if err != nil {
					return fmt.Errorf("vault: %w", err)
				}
				va := vault.NewVaultAgent(store)
				va.SetDefaultLifetime(cfg.DefaultLifetime)
				va.SetTrackUse(cfg.TrackUse)
				defer func() {
					if ownsSocket { // else the vault is another daemon's
						_ = va.Flush()
					}
				}()
				unlockAtSignIn(va, store, cfg, sink, quickunlock.Windows, os.Stderr)
				ext = va
			}
		} else {
			ext = agent.NewKeysAgentWithLifetime(cfg.KeyPaths, cfg.EncryptedKeys, cfg.DefaultLifetime, os.Stderr)
		}
		if n, ok := ext.(agent.ExpiryNotifier); ok {
			n.OnCertExpired(func(fp, comment string, cert *ssh.Certificate) {
				sink.Record(agent.Event{Time: time.Now(), Op: agent.EventCertExpired, KeyFP: fp, KeyComment: comment,
					Detail: cert.KeyId, Result: agent.ResultOK})
				hub.Notify(agent.WatchState)
			})
		}
		approver := newApprover(cfg, hub)
		asks := agent.WithApprover(approver)
		rules := agent.WithHostRules(hostrules.Follow(cfg))
		watch := agent.WithHub(hub)
		cards := agent.WithCards(cardKeys(cfg.Hardware, os.Stderr))
		go hub.WatchExpiring(ctx, certNotice, func() []agent.WatchEvent { return certificates(ext) })
		meta, flush := keyMeta(cfg, ext, os.Stderr)
		defer func() {
			if ownsSocket {
				flush()
			}
		}()
		locks := watchLocks(ctx, cfg, newAutoLocked(ext, approver, sink, hub), os.Stderr)
		handle = func(conn net.Conn) {
			agent.ServeClient(ext, conn, agent.ClientOf(conn), sink, asks, rules, meta, watch, cards, agent.WithLockPolicer(locks))
		}
		onSocket := listening
		listening = func() {
			hub.Serving(agent.Endpoint{Via: ownVia(), Address: socketPath})
			onSocket()
		}
		if cfg.PageantEmulation {
			// Pageant clients get the same keyring, but only once the pipe is
			// this daemon's: one refused because another agent answers there
			// must not take the Pageant window either. The window is up before
			// the daemon says it is ready, so a Pageant client started right
			// after `sshush start` finds it.
			onPipe := listening
			listening = func() {
				status := pageant.Serve(func(pid uint32) sshagent.Agent {
					return agent.WithClient(ext, agent.ClientFor(agent.ViaPageant, transport.PeerProcess(pid)), sink, asks, rules, meta, watch, cards)
				}, os.Stderr)
				if status == pageant.Serving {
					hub.Serving(agent.Endpoint{Via: agent.ViaPageant, Address: "window"})
				}
				// A program that has the window may have the pipe's place as
				// well, or leave it free; either way PuTTY is left to it.
				if status == pageant.Serving || status == pageant.Failed {
					pageantDone = pageant.ServePipe(ctx, func(conn net.Conn) {
						agent.ServeClient(ext, conn, agent.ClientFor(agent.ViaPageant, transport.PeerOf(conn)), sink, asks, rules, meta, watch, cards)
					}, os.Stderr)
					if pageantDone != nil {
						hub.Serving(agent.Endpoint{Via: agent.ViaPageant, Address: "pipe"})
					}
				}
				onPipe()
			}
		}
		if cfg.CygwinSocket != "" {
			// Cygwin and MSYS2 programs (Git Bash's ssh) the same way: once the
			// pipe is this daemon's, with the file in place before it says it
			// is ready.
			onPipe := listening
			listening = func() {
				cygwinDone = serveCygwinSocket(ctx, cfg.CygwinSocket, ext, sink, func() {
					hub.Serving(agent.Endpoint{Via: agent.ViaCygwin, Address: cfg.CygwinSocket})
				}, asks, rules, meta, watch, cards)
				onPipe()
			}
		}
		if cfg.HyperVPort != 0 {
			// WSL too, with what the pipe's clients get.
			onPipe := listening
			listening = func() {
				hvDone = serveHyperV(ctx, cfg.HyperVPort, socketPath, func(conn net.Conn, c agent.Client) {
					agent.ServeClient(ext, conn, c, sink, asks, rules, meta, watch, cards, agent.WithLockPolicer(locks))
				}, func() {
					hub.Serving(agent.Endpoint{Via: agent.ViaWSL, Address: fmt.Sprintf("Hyper-V socket, port %d", cfg.HyperVPort)})
				})
				onPipe()
			}
		}
	}
	os.Setenv("SSH_AUTH_SOCK", socketPath)
	err = agent.ListenAndHandle(ctx, socketPath, handle, agent.WithReady(listening))
	stop()
	if pageantDone != nil {
		<-pageantDone
	}
	if cygwinDone != nil {
		<-cygwinDone // its socket file is removed before the daemon exits
	}
	if hvDone != nil {
		<-hvDone
	}
	if pidFileErr != nil {
		return pidFileErr
	}
	if err != nil {
		if errors.Is(err, agent.ErrAlreadyRunning) {
			return fmt.Errorf("agent already running at %s", utils.DisplayPath(socketPath))
		}
		return err
	}
	return nil
}

// cardKeys gives the keys of the smartcards that [[hardware]] in config names,
// or nil when it names none. Windows is asked each time: cards come and go.
func cardKeys(list []config.Hardware, w io.Writer) func() []agent.CardKey {
	if len(list) == 0 {
		return nil
	}
	if err := hw.Available(hw.KindCard); err != nil {
		fmt.Fprintf(w, "sshushd: [[hardware]] is not used: %v\n", err)
		return nil
	}
	named := map[string]bool{}
	auto := false
	for _, h := range list {
		auto = auto || h.Auto
		named[hw.Thumbprint(h.Thumbprint)] = h.Thumbprint != ""
	}
	return func() []agent.CardKey {
		keys, err := hw.ListCards()
		if err != nil {
			return nil
		}
		return slices.DeleteFunc(keys, func(k agent.CardKey) bool { return !auto && !named[k.Thumbprint] })
	}
}

// keyMeta keeps the details of an agent's keys, when that is not for the agent
// to do. flush writes what is yet to be written.
func keyMeta(cfg config.Config, ext sshagent.ExtendedAgent, w io.Writer) (opt agent.ClientOption, flush func()) {
	none := agent.WithKeyMeta(nil)
	if _, ok := ext.(agent.MetaKeeper); ok || cfg.Dir == "" {
		return none, func() {}
	}
	s, err := keymeta.Open(keymeta.File(cfg.Dir), cfg.TrackUse)
	if err != nil {
		fmt.Fprintf(w, "sshushd: keys' details are not kept: %v\n", err)
		return none, func() {}
	}
	return agent.WithKeyMeta(s), func() { _ = s.Flush() }
}

// newApprover is what asks before keys are used, as [approval] says.
func newApprover(cfg config.Config, hub *agent.Hub) agent.Approver {
	return approval.New(approval.Options{
		Mode:     cfg.Approval.Mode,
		Method:   cfg.Approval.Method,
		Remember: cfg.Approval.Remember,
		Headless: cfg.Approval.Headless,

		SkipTouch: cfg.Approval.SkipTouch,
		Verify:    winhello.Verify,
		Changed:   func() { hub.Notify(agent.WatchApproval) },
	})
}

// openAgentLog opens the log [log] describes. One that is off is there too, to
// be turned on while the agent runs.
func openAgentLog(cfg config.Config, hub *agent.Hub) (sink agent.EventSink, closeLog func()) {
	opts := audit.Options{
		Level:        cfg.Log.Level,
		File:         platform.AgentLogPath(cfg.Log.File),
		MaxSizeMB:    cfg.Log.MaxSizeMB,
		Keep:         cfg.Log.Keep,
		ListRequests: cfg.Log.ListRequests,
		EventLog:     cfg.Log.EventLog,
		Recorded:     func() { hub.Notify(agent.WatchActivity) },
	}
	l := audit.New(opts, os.Stderr)
	return l, l.Close
}

// writePidFile records this process's pid at path, for `sshush stop` and
// `sshush status` to find the daemon by.
func writePidFile(path string) error {
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644); err != nil {
		return fmt.Errorf("write pidfile: %w", err)
	}
	return nil
}

// agentDaemonSupported reports whether cfg describes an agent this daemon
// serves. With [agent].type = "external" the socket belongs to somebody else's
// agent: serving a keyring there would answer in its place once it went away.
// The CLI refuses before it gets this far; this is for every other caller, the
// TUI's start button among them. [agent].type = "windows" is served, by
// relaying, but only where there is a Windows side to relay to.
func agentDaemonSupported(cfg config.Config) error {
	if cfg.IsExternal() {
		return errors.New(`[agent].type = "external": sshush does not run a daemon for an agent it does not manage`)
	}
	if cfg.RelaysToWindows() && goruntime.GOOS == "windows" {
		// Here the agent is this daemon, not something to relay to.
		return errors.New(`[agent].type = "windows" is for sshush inside WSL; on Windows itself use "vault" or "keys"`)
	}
	return nil
}

// RunServerOnly runs the TCP SSH server daemon in the current process: detaches
// and runs the server (connecting to the agent socket for auth when [server].authorized_keys is not set).
// Call only from the sshushd binary when invoked with --server.
//
// As with RunDaemonOnly, the pidfile is written once this process holds the
// port and removed on exit only then: a second server that finds the port taken
// must not replace, then delete, the pidfile of the one that has it.
// ready, if non-nil, is signaled once the listener is accepting connections and
// the pidfile exists.
func RunServerOnly(cfg config.Config, pidFilePath string, ready *readypipe.Child) error {
	if err := serverSupported(); err != nil {
		return err
	}
	if cfg.ServerListenPort <= 0 {
		return fmt.Errorf("[server].listen_port must be set in config (e.g. listen_port = 2222 under [server])")
	}
	port := int(cfg.ServerListenPort)
	listenAddr := ":" + strconv.Itoa(port)

	var authSource server.AuthKeySource
	if cfg.ServerAuthorizedKeys != "" {
		fa, err := server.NewFileAuth(cfg.ServerAuthorizedKeys)
		if err != nil {
			return fmt.Errorf("server authorized_keys %s: %w", utils.DisplayPath(cfg.ServerAuthorizedKeys), err)
		}
		authSource = fa
	} else {
		// Not dialled here: the agent is asked per connection, so the server
		// tolerates it starting later or being replaced by a reload.
		authSource = &server.SocketAuth{SocketPath: cfg.SocketPath}
	}
	// Resolve and create the host key before detaching, so a bad path is reported
	// to the caller rather than disappearing into a background process.
	hostKeyPath := platform.ServerHostKeyPath(cfg.ServerHostKey)
	if _, err := server.EnsureHostKey(hostKeyPath); err != nil {
		return fmt.Errorf("server host key %s: %w", utils.DisplayPath(hostKeyPath), err)
	}
	// Same for the shell: a typo here would otherwise fail every connection, with
	// nothing on the client's side saying why.
	if cfg.ServerShell != "" {
		if _, err := server.ResolveShell(cfg.ServerShell); err != nil {
			return fmt.Errorf("server shell: %w", err)
		}
	}
	var passwords server.PasswordSource
	var vaultFile string
	if cfg.ServerPasswordAuth {
		var err error
		if vaultFile, err = passwordAuthVault(cfg); err != nil {
			return err
		}
		passwords = &server.VaultPassphraseAuth{VaultPath: vaultFile}
	}
	// And the log: a bad path or level found after detaching would leave a server
	// running with nothing recording what it does.
	logLevel, err := server.ParseLogLevel(cfg.ServerLogLevel)
	if err != nil {
		return fmt.Errorf("[server].%w", err)
	}
	logPath := platform.ServerLogPath(cfg.ServerLogFile)
	if err := prepareServerLog(logPath); err != nil {
		return fmt.Errorf("server log %s: %w", utils.DisplayPath(logPath), err)
	}
	logFile := newServerLogWriter(logPath)
	defer logFile.Close()
	logger := slog.New(server.NewLogHandler(logFile, logLevel))

	if err := detachProcess(); err != nil {
		return err
	}

	starting := []any{"version", version.Line("sshushd"), "pid", os.Getpid()}
	if cfg.ServerAuthorizedKeys != "" {
		starting = append(starting, "authorized_keys", cfg.ServerAuthorizedKeys)
	} else {
		starting = append(starting, "agent_socket", cfg.SocketPath)
	}
	if passwords != nil {
		starting = append(starting, "password_vault", vaultFile)
	}
	logger.Info("server starting", starting...)

	srv := &server.Server{
		ListenAddr:  listenAddr,
		AuthKeys:    authSource,
		HostKeyPath: hostKeyPath,
		Shell:       cfg.ServerShell,
		Passwords:   passwords,
		Log:         logger,
	}
	// Set by srv.Ready, which ListenAndServe calls on this goroutine.
	var (
		ownsPidFile bool
		pidFileErr  error
	)
	defer func() {
		if ownsPidFile {
			_ = os.Remove(pidFilePath)
		}
	}()
	srv.Ready = func() {
		if pidFilePath != "" {
			if err := writePidFile(pidFilePath); err != nil {
				// Closing here makes ListenAndServe return instead of serving.
				pidFileErr = err
				_ = srv.Close()
				return
			}
			ownsPidFile = true
		}
		ready.Ready()
	}

	// SIGTERM is how `sshush server stop` asks the server to go. Catching it, rather
	// than dying mid-write, is what gives the log its last line and hangs up on live
	// sessions the way a disconnect would.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	go func() {
		logger.Info("server stopping", "signal", (<-signals).String())
		_ = srv.Close()
	}()

	err = srv.ListenAndServe()
	if err == nil {
		// A server closed for want of a pidfile returns nil like any other close.
		err = pidFileErr
	}
	if err != nil {
		logger.Error("server failed", "err", err)
		return err
	}
	return nil
}

// passwordAuthVault resolves the vault file [server].password_auth checks
// passwords against. No vault configured, a missing file, or a vault never
// initialized is an error before the server starts: each would refuse every
// password, with nothing saying why.
func passwordAuthVault(cfg config.Config) (string, error) {
	if cfg.VaultPath == "" {
		return "", fmt.Errorf("[server].password_auth needs [vault].vault_path: passwords are checked against the vault's passphrase")
	}
	path := vault.ResolveToFile(cfg.VaultPath)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("[server].password_auth: vault %s: %w", utils.DisplayPath(path), err)
	}
	store, err := vault.Open(path)
	if err != nil {
		return "", fmt.Errorf("[server].password_auth: %w", err)
	}
	if store.GetMetadata() == nil {
		return "", fmt.Errorf("[server].password_auth: vault %s is not initialized; run 'sshush vault init' first", utils.DisplayPath(path))
	}
	return path, nil
}

// WaitForSocket waits until the socket at socketPath is accepting connections or timeout.
// Used by the CLI after starting sshushd to confirm the daemon is up before exiting.
func WaitForSocket(socketPath string, maxAttempts int, interval time.Duration) bool {
	for i := 0; i < maxAttempts; i++ {
		if conn, err := transport.Dial(socketPath); err == nil {
			conn.Close()
			return true
		}
		time.Sleep(interval)
	}
	return false
}

// CheckAlreadyRunning returns true if something is already listening on the socket.
func CheckAlreadyRunning(socketPath string) bool {
	return checkAlreadyRunning(socketPath)
}

// serveCygwinSocket serves ext on a Cygwin socket file at path until ctx is
// done, and returns once the file is in place, or once it has failed. A
// failure is said on stderr and leaves the rest of the agent serving. The
// channel returned is closed when it has stopped and removed its file. up is
// called if it is in place.
func serveCygwinSocket(ctx context.Context, path string, ext sshagent.ExtendedAgent, sink agent.EventSink, up func(), opts ...agent.ClientOption) <-chan struct{} {
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() {
		defer close(done)
		err := cygsock.Serve(ctx, path, func(conn net.Conn) {
			c := agent.ClientFor(agent.ViaCygwin, transport.PeerProcess(cygsock.PeerPID(conn)))
			agent.ServeClient(ext, conn, c, sink, opts...)
		}, func() { close(ready) })
		if err != nil {
			fmt.Fprintf(os.Stderr, "sshushd: Cygwin socket %s: %v; Git Bash's ssh will not find the agent\n", utils.DisplayPath(path), err)
		}
	}()
	select {
	case <-ready:
		up()
	case <-done:
	}
	return done
}

// serveHyperV serves the agent to WSL on a Hyper-V socket until ctx is done. A
// failure is said on stderr and leaves the rest of the agent serving: WSL then
// gets here through sshush.exe. The channel returned is closed once it has
// stopped and removed its file.
func serveHyperV(ctx context.Context, port uint32, socketPath string, serve func(net.Conn, agent.Client), up func()) <-chan struct{} {
	done, ready := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		path := hvsock.InfoPath(platform.RuntimeDataDir())
		err := hvsock.Serve(ctx, port, path, socketPath, func(conn net.Conn) {
			defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
			_ = bridge.ServeMux(conn, bridge.Hello{Version: version.Version}, func(c agent.Client) (io.ReadWriteCloser, error) {
				c.Via = agent.ViaWSL // whatever it says
				near, far := net.Pipe()
				go serve(far, c)
				return near, nil
			})
		}, func() { close(ready) })
		if err != nil {
			fmt.Fprintf(os.Stderr, "sshushd: Hyper-V socket: %v; WSL will use sshush.exe\n", err)
		}
	}()
	select {
	case <-ready:
		up()
	case <-done:
	}
	return done
}

// ownVia is how the agent's own pipe or socket is called.
func ownVia() string {
	if goruntime.GOOS == "windows" {
		return agent.ViaPipe
	}
	return agent.ViaUnix
}

// certNotice is how long before a certificate expires front ends are told.
const certNotice = 15 * time.Minute

// certificates is those ext holds that expire.
func certificates(ext sshagent.ExtendedAgent) []agent.WatchEvent {
	list, err := ext.List()
	if err != nil {
		return nil
	}
	var out []agent.WatchEvent
	for _, k := range list {
		cert := agent.CertOf(k)
		if cert == nil {
			continue
		}
		if end := agent.CertExpiry(cert); !end.IsZero() {
			out = append(out, agent.WatchEvent{KeyFP: agent.KeyFingerprint(k), KeyComment: k.Comment, Expires: &end})
		}
	}
	return out
}
