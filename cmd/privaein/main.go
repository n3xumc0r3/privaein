// Command privaein is the native age-privacy Discord client: encrypted chat,
// contacts, per-chat auto encryption and a proxy-aware voice transport check.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gioui.org/app"

	"golang.org/x/term"

	"github.com/n3xumc0r3/privaein/internal/discord"
	"github.com/n3xumc0r3/privaein/internal/gui"
	"github.com/n3xumc0r3/privaein/internal/privacy"
	"github.com/n3xumc0r3/privaein/internal/store"
	"github.com/n3xumc0r3/privaein/internal/voice"
)

// session loads config+keyring and builds the clients.
type session struct {
	config   *store.Config
	ring     *privacy.Keyring
	client   *discord.Client
	gateway  *discord.Gateway
	voice    *voice.Session
	token    string
	shutdown context.CancelFunc
	ctx      context.Context
}

func openSession() (*session, error) {
	config, err := store.Load()
	if err != nil {
		return nil, err
	}
	ring, err := privacy.Load()
	if err != nil {
		return nil, err
	}
	token := os.Getenv("PRIVAEIN_TOKEN")
	if token == "" {
		token = config.Token
	}
	if token == "" {
		return nil, errors.New("no token: run `privaein token set <TOKEN>` or export PRIVAEIN_TOKEN")
	}
	if _, err := ring.EnsureIdentity(); err != nil {
		return nil, err
	}
	if err := ring.Save(); err != nil {
		return nil, err
	}
	socksAddr := config.SOCKS5
	socksUser, socksPass := config.SOCKSUser, config.SOCKSPass
	if socksAddr != "" && strings.HasPrefix(socksAddr, "socks5://") {
		socksAddr = strings.TrimPrefix(socksAddr, "socks5://")
	} else if socksAddr != "" && strings.HasPrefix(socksAddr, "socks5h://") {
		socksAddr = strings.TrimPrefix(socksAddr, "socks5h://")
	}
	client := discord.NewClient(discord.Options{
		Token:      token,
		SOCKS5Addr: socksAddr,
		SOCKSUser:  socksUser,
		SOCKSPass:  socksPass,
	})
	ctx, cancel := context.WithCancel(context.Background())
	gateway := discord.NewGateway(client)
	voiceSession := voice.NewSession(voice.Options{
		Client:     client,
		Gateway:    gateway,
		SOCKS5Addr: socksAddr,
		SOCKSUser:  socksUser,
		SOCKSPass:  socksPass,
	})
	return &session{
		config:   config,
		ring:     ring,
		client:   client,
		gateway:  gateway,
		voice:    voiceSession,
		token:    token,
		shutdown: cancel,
		ctx:      ctx,
	}, nil
}

// connectedGateway starts the gateway when a command needs live events.
func (s *session) connectedGateway() error {
	if _, err := s.client.Me(s.ctx); err != nil {
		return err
	}
	go func() {
		if err := s.gateway.Run(s.ctx); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "gateway:", err)
		}
	}()
	// Give READY a moment; live commands tolerate a slightly later connect.
	time.Sleep(700 * time.Millisecond)
	return nil
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func usage() {
	fmt.Print(`privaein — native age-privacy Discord client

  (no command)             open the graphical client (default)
  gui                      open the graphical client
  login                    interactive sign-in: email/password (+ 2FA code)
  token set TOKEN          store the account token (0600 config)
  token clear              forget the stored token
  proxy socks5://[u:p@]HOST:PORT   route every connection through SOCKS5
  proxy clear              go direct
  pubkey                   print this device's age1… public key
  identity new             rotate the device age key
  contacts add NAME KEY    add an encryption contact
  contacts rm NAME         remove a contact
  contacts ls              list contacts
  autoenc CHANNEL on|off   encrypt every message in that chat
  ls                       list DM conversations and guild text channels
  read CHANNEL [N]         print the last N messages (decrypting blocks)
  send CHANNEL TEXT…       send, encrypted when the chat has autoenc on
  encsend CHANNEL NAME TEXT…  encrypt to a named contact now
  watch [CHANNEL]          live timeline; decrypts what your key opens
  call GUILD CHANNEL       full voice call: mic + speakers over the proxy path
  voicecheck GUILD CHANNEL join voice and verify UDP discovery (proxy-aware)
`)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:]); err != nil {
		die(err)
	}
}

// guiMain runs the Gio window; Gio needs its own main thread handling.
func guiMain() error {
	done := make(chan error, 1)
	go func() {
		config, err := store.Load()
		if err != nil {
			done <- err
			return
		}
		ring, err := privacy.Load()
		if err != nil {
			done <- err
			return
		}
		done <- gui.New(config, ring).Run()
	}()
	app.Main()
	return <-done
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return guiMain()
	}
	command, rest := args[0], args[1:]
	switch command {
	case "gui":
		return guiMain()
	case "help", "-h", "--help":
		usage()
		return nil
	case "login":
		return loginInteractive(ctx)
	case "token":
		return tokenCommand(rest)
	case "proxy":
		return proxyCommand(rest)
	case "pubkey":
		return pubKeyCommand()
	case "identity":
		return identityCommand(rest)
	case "contacts":
		return contactsCommand(rest)
	case "autoenc":
		return autoEncCommand(rest)
	default:
	}

	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.shutdown()

	switch command {
	case "ls":
		return listChannels(sess, ctx)
	case "read":
		return readCommand(sess, ctx, rest)
	case "send":
		return sendCommand(sess, ctx, rest, false, nil)
	case "encsend":
		if len(rest) < 3 {
			return errors.New("usage: encsend CHANNEL CONTACT TEXT…")
		}
		return sendCommand(sess, ctx, append([]string{rest[0]}, rest[2:]...), true, []string{rest[1]})
	case "watch":
		return watchCommand(sess, ctx, rest)
	case "call":
		return callCommand(sess, ctx, rest)
	case "voicecheck":
		return voiceCheckCommand(sess, ctx, rest)
	default:
		usage()
		return fmt.Errorf("unknown command %q", command)
	}
}

// loginInteractive signs in with email/password (and a 2FA code when asked),
// saving the token like the GUI path does.
func loginInteractive(ctx context.Context) error {
	config, err := store.Load()
	if err != nil {
		return err
	}
	addr, user, pass, err := store.ResolveProxy(config.SOCKS5)
	if err != nil {
		return err
	}
	client := discord.NewClient(discord.Options{
		SOCKS5Addr: addr,
		SOCKSUser:  user,
		SOCKSPass:  pass,
	})
	reader := bufio.NewReader(os.Stdin)
	fmt.Print("email or phone: ")
	login, _ := reader.ReadString('\n')
	login = strings.TrimSpace(login)
	fmt.Print("password: ")
	passwordBytes, _ := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if login == "" || len(passwordBytes) == 0 {
		return errors.New("email and password are required")
	}
	result, err := client.EmailPassword(ctx, login, string(passwordBytes))
	if err != nil {
		return err
	}
	token := result.Token
	if result.Captcha {
		return errors.New("Discord asked for a captcha on the password path; use the QR sign-in in the GUI")
	}
	if result.Mfa != nil {
		if result.Mfa.Sms && !result.Mfa.Totp {
			if err := client.SendSms(ctx, result.Mfa); err != nil {
				return err
			}
			fmt.Println("a code was sent by SMS")
			fmt.Print("code: ")
		} else {
			fmt.Print("2FA code: ")
		}
		code, _ := reader.ReadString('\n')
		token, err = client.MfaTotp(ctx, result.Mfa, strings.TrimSpace(code))
		if err != nil {
			return err
		}
	}
	clean, err := discord.NormalizeToken(token)
	if err != nil {
		return err
	}
	config.Token = clean
	if err := store.Save(config); err != nil {
		return err
	}
	fmt.Println("signed in; the token is stored in the local config")
	return nil
}

func tokenCommand(rest []string) error {
	if len(rest) != 2 {
		return errors.New("usage: token set TOKEN | token clear")
	}
	config, err := store.Load()
	if err != nil {
		return err
	}
	switch rest[0] {
	case "set":
		config.Token = strings.TrimSpace(rest[1])
	case "clear":
		config.Token = ""
	default:
		return errors.New("usage: token set TOKEN | token clear")
	}
	return store.Save(config)
}

func proxyCommand(rest []string) error {
	if len(rest) != 2 {
		return errors.New("usage: proxy socks5://HOST:PORT | proxy clear")
	}
	config, err := store.Load()
	if err != nil {
		return err
	}
	switch rest[0] {
	case "set":
		url := strings.TrimSpace(rest[1])
		if !strings.HasPrefix(url, "socks5://") && !strings.HasPrefix(url, "socks5h://") {
			return errors.New("only socks5:// and socks5h:// proxies are supported")
		}
		config.SOCKS5 = url
	case "clear":
		config.SOCKS5 = ""
		config.SOCKSUser = ""
		config.SOCKSPass = ""
	default:
		return errors.New("usage: proxy socks5://HOST:PORT | proxy clear")
	}
	return store.Save(config)
}

func pubKeyCommand() error {
	ring, err := privacy.Load()
	if err != nil {
		return err
	}
	key, err := ring.EnsureIdentity()
	if err != nil {
		return err
	}
	if err := ring.Save(); err != nil {
		return err
	}
	fmt.Println(key)
	return nil
}

func identityCommand(rest []string) error {
	if len(rest) != 1 || rest[0] != "new" {
		return errors.New("usage: identity new")
	}
	ring, err := privacy.Load()
	if err != nil {
		return err
	}
	key, err := ring.Regenerate()
	if err != nil {
		return err
	}
	if err := ring.Save(); err != nil {
		return err
	}
	fmt.Println("new device key:", key)
	fmt.Println("old messages encrypted to the previous key stay readable only with it")
	return nil
}

func contactsCommand(rest []string) error {
	ring, err := privacy.Load()
	if err != nil {
		return err
	}
	switch {
	case len(rest) == 3 && rest[0] == "add":
		if err := ring.AddContact(rest[1], rest[2]); err != nil {
			return err
		}
	case len(rest) == 2 && rest[0] == "rm":
		if !ring.RemoveContact(rest[1]) {
			return fmt.Errorf("no contact named %q", rest[1])
		}
	case len(rest) == 1 && rest[0] == "ls":
		for _, contact := range ring.Contacts {
			fmt.Printf("%s\t%s\n", contact.Name, contact.Recipient)
		}
		return nil
	default:
		return errors.New("usage: contacts add NAME KEY | contacts rm NAME | contacts ls")
	}
	return ring.Save()
}

func autoEncCommand(rest []string) error {
	if len(rest) != 2 || (rest[1] != "on" && rest[1] != "off") {
		return errors.New("usage: autoenc CHANNEL on|off")
	}
	ring, err := privacy.Load()
	if err != nil {
		return err
	}
	ring.SetAutoEncrypt(rest[0], rest[1] == "on")
	return ring.Save()
}

func listChannels(sess *session, ctx context.Context) error {
	channels, err := sess.client.DMChannels(ctx)
	if err != nil {
		return err
	}
	for _, channel := range channels {
		name := channel.Name
		if name == "" {
			name = "dm " + channel.ID
		}
		fmt.Printf("%s\t%s\n", channel.ID, name)
	}
	return nil
}

// resolveChannel accepts a raw id or a unique name suffix from `ls`.
func resolveChannel(channels []discord.Channel, want string) (string, error) {
	for _, channel := range channels {
		if channel.ID == want {
			return channel.ID, nil
		}
	}
	var matches []string
	for _, channel := range channels {
		if strings.Contains(strings.ToLower(channel.Name), strings.ToLower(want)) {
			matches = append(matches, channel.ID)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return "", fmt.Errorf("no channel matches %q", want)
	default:
		return "", fmt.Errorf("%q matches several channels; use the id", want)
	}
}

func render(sess *session, author, content string) string {
	plain, _ := privacy.Decrypt(content, sess.ring)
	return fmt.Sprintf("[%s] %s", author, plain)
}

func readCommand(sess *session, ctx context.Context, rest []string) error {
	if len(rest) < 1 {
		return errors.New("usage: read CHANNEL [N]")
	}
	limit := 20
	if len(rest) > 1 {
		if _, err := fmt.Sscanf(rest[1], "%d", &limit); err != nil || limit < 1 || limit > 100 {
			return errors.New("N must be 1..100")
		}
	}
	messages, err := sess.client.Messages(ctx, rest[0], limit)
	if err != nil {
		return err
	}
	for i := len(messages) - 1; i >= 0; i-- {
		message := messages[i]
		fmt.Printf("%s %s\n", message.Timestamp, render(sess, message.Author.Username, message.Content))
	}
	return nil
}

func sendCommand(sess *session, ctx context.Context, rest []string, forceEncrypt bool, contactNames []string) error {
	if len(rest) < 2 {
		return errors.New("usage: send CHANNEL TEXT…")
	}
	channel, text := rest[0], strings.Join(rest[1:], " ")
	channels, err := sess.client.DMChannels(ctx)
	if err == nil {
		if id, err := resolveChannel(channels, channel); err == nil {
			channel = id
		}
	}
	encrypt := forceEncrypt || sess.ring.AutoEncrypts(channel)
	if !encrypt {
		message, err := sess.client.SendMessage(ctx, channel, text)
		if err != nil {
			return err
		}
		fmt.Println("sent", message.ID)
		return nil
	}
	var recipients []string
	if forceEncrypt {
		recipients = contactNames
	}
	blocks, err := sess.ring.ContactRecipients(recipients)
	if err != nil {
		return err
	}
	self, err := sess.ring.Recipient()
	if err != nil {
		return err
	}
	block, err := privacy.Encrypt([]byte(text), blocks, self)
	if err != nil {
		return err
	}
	message, err := sess.client.SendMessage(ctx, channel, block)
	if err != nil {
		return err
	}
	fmt.Println("sent encrypted", message.ID)
	return nil
}

func watchCommand(sess *session, ctx context.Context, rest []string) error {
	if err := sess.connectedGateway(); err != nil {
		return err
	}
	var filter string
	if len(rest) > 0 {
		channels, err := sess.client.DMChannels(ctx)
		if err != nil {
			return err
		}
		id, err := resolveChannel(channels, rest[0])
		if err == nil {
			filter = id
		} else {
			filter = rest[0]
		}
	}
	fmt.Println("watching; ^C to stop")
	events := sess.gateway.Subscribe()
	defer sess.gateway.Unsubscribe(events)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sess.gateway.Done:
			return nil
		case event := <-events:
			if event.Type != "MESSAGE_CREATE" {
				continue
			}
			var message discord.Message
			if err := json.Unmarshal(event.Data, &message); err != nil {
				continue
			}
			if filter != "" && message.ChannelID != filter {
				continue
			}
			fmt.Printf("%s %s\n", time.Now().Format("15:04:05"), render(sess, message.Author.Username, message.Content))
		}
	}
}

// callCommand joins a voice channel with full audio: mic in, mixed speakers out.
func callCommand(sess *session, ctx context.Context, rest []string) error {
	if len(rest) != 2 {
		return errors.New("usage: call GUILD_ID VOICE_CHANNEL_ID")
	}
	if err := sess.connectedGateway(); err != nil {
		return err
	}
	call, err := sess.voice.StartCall(ctx, rest[0], rest[1])
	if err != nil {
		return err
	}
	defer call.Stop()
	transport := call.Transport()
	fmt.Printf("call up on %s\n  media via proxy=%v, discovered %s:%d, dave protocol %d\n",
		transport.Endpoint, transport.ViaProxy, transport.ObservedIP, transport.ObservedPort, transport.DAVEProtocol)
	fmt.Println("commands: m mute · d deafen · l leave")
	call.OnStatus = func(line string) { fmt.Println(line) }
	stdin := bufio.NewScanner(os.Stdin)
	for stdin.Scan() {
		switch strings.TrimSpace(stdin.Text()) {
		case "m":
			call.SetMute(!call.Muted())
			fmt.Println(muteLine(call.Muted()))
		case "d":
			call.SetDeafen(!call.Deafened())
			fmt.Println(deafenLine(call.Deafened()))
		case "l":
			_ = sess.voice.Leave(rest[0])
			return nil
		default:
			fmt.Println("commands: m mute · d deafen · l leave")
		}
	}
	_ = sess.voice.Leave(rest[0])
	return nil
}

func muteLine(muted bool) string {
	if muted {
		return "🎙 microphone muted"
	}
	return "🎙 microphone live"
}

func deafenLine(deafened bool) string {
	if deafened {
		return "🎧 deafened"
	}
	return "🎧 audio live"
}

// voiceCheckCommand joins a voice channel and verifies the UDP media path,
// reporting whether datagrams ride the SOCKS5 relay.
func voiceCheckCommand(sess *session, ctx context.Context, rest []string) error {
	if len(rest) != 2 {
		return errors.New("usage: voicecheck GUILD_ID VOICE_CHANNEL_ID")
	}
	if err := sess.connectedGateway(); err != nil {
		return err
	}
	transport, err := sess.voice.Join(ctx, rest[0], rest[1])
	if err != nil {
		return err
	}
	defer transport.Close()
	fmt.Printf("joined %s\n  discovery: %s:%d observed (via proxy: %v)\n  ssrc: %d  dave protocol: %d (0 = transport-only)\n",
		transport.Endpoint, transport.ObservedIP, transport.ObservedPort, transport.ViaProxy, transport.SSRC, transport.DAVEProtocol)
	fmt.Println("media path is up; ^C to leave")
	go func() {
		for {
			if _, err := transport.Read(); err != nil {
				return
			}
			fmt.Print(".")
		}
	}()
	<-ctx.Done()
	_ = sess.voice.Leave(rest[0])
	return nil
}
