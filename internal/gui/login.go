package gui

import (
	"errors"
	"image"
	"image/color"
	"strings"
	"sync"
	"time"

	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/n3xumc0r3/privaein/internal/discord"
	"github.com/n3xumc0r3/privaein/internal/store"
	"github.com/skip2/go-qrcode"
)

// loginMode selects the sign-in path on the login screen.
type loginMode int

const (
	modeQR loginMode = iota
	modePassword
	modeToken
)

// loginState drives the login screen widgets and the running attempts.
type loginState struct {
	mu sync.Mutex

	mode loginMode

	email    widget.Editor
	password widget.Editor
	token    widget.Editor
	proxy    widget.Editor
	totp     widget.Editor

	modeQRBtn    widget.Clickable
	modePWBtn    widget.Clickable
	modeTokenBtn widget.Clickable
	connectBtn   widget.Clickable
	mfaSubmit    widget.Clickable
	smsBtn       widget.Clickable
	refreshQR    widget.Clickable

	qrImage      *image.RGBA
	qrStatus     string
	qrScannedBy  string
	qrRenewals   int
	stopQr       chan struct{}
	qrRunning    bool
	mfaChallenge *discord.MfaChallenge
	awaiting     string // "password", "totp", "sms"
	busy         bool
}

// startQrLogin runs the remote-auth handshake in the background and draws the
// code as it arrives; an expired code renews itself a few times.
func (w *Window) startQrLogin() {
	st := &w.login
	st.mu.Lock()
	if st.qrRunning {
		st.mu.Unlock()
		return
	}
	st.qrRunning = true
	if st.stopQr != nil {
		close(st.stopQr)
	}
	stop := make(chan struct{})
	st.stopQr = stop
	st.qrStatus = "generating a code…"
	st.qrImage = nil
	st.qrScannedBy = ""
	st.mu.Unlock()
	w.invalidate()

	go func() {
		defer func() {
			st.mu.Lock()
			st.qrRunning = false
			st.mu.Unlock()
			w.invalidate()
		}()
		auth, err := discord.NewQrAuth()
		if err != nil {
			st.mu.Lock()
			st.qrStatus = "could not create a QR key"
			st.mu.Unlock()
			w.invalidate()
			return
		}
		for attempt := 0; attempt <= 4; attempt++ {
			select {
			case <-stop:
				return
			default:
			}
			ticket, err := auth.Approve(w.appContext(), w.state.client, func(p discord.QrProgress) {
				st.mu.Lock()
				switch p.Phase {
				case "code":
					st.qrStatus = "scan with the Discord mobile app"
					st.qrImage = renderQR(p.Code)
				case "scanned":
					if p.Account != nil {
						st.qrScannedBy = p.Account.Name
						st.qrStatus = "confirm on the phone (" + p.Account.Name + ")"
					} else {
						st.qrScannedBy = ""
						st.qrStatus = "scanned; confirm on the phone"
					}
				}
				st.mu.Unlock()
				w.invalidate()
			})
			if err == nil {
				st.mu.Lock()
				st.qrStatus = "exchanging the ticket for a session…"
				st.mu.Unlock()
				w.invalidate()
				w.finishQrTicket(auth, ticket)
				return
			}
			st.mu.Lock()
			switch {
			case errors.Is(err, discord.ErrQrCancelled):
				st.qrStatus = "the phone declined; showing a new code"
			case errors.Is(err, discord.ErrQrExpired):
				if attempt >= 4 {
					st.qrStatus = "the code expired; press refresh"
					st.mu.Unlock()
					w.invalidate()
					return
				}
				st.qrStatus = "the code expired; showing a new one"
			case errors.Is(err, discord.ErrCaptchaRequired):
				st.qrStatus = "Discord asked for a captcha on this route; try again"
			default:
				st.qrStatus = err.Error()
				st.mu.Unlock()
				w.invalidate()
				return
			}
			st.mu.Unlock()
			w.invalidate()
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
		}
	}()
}

// finishQrTicket trades the approved ticket for a token and opens the session.
func (w *Window) finishQrTicket(auth *discord.QrAuth, ticket string) {
	st := &w.state
	encrypted, err := st.client.ExchangeQrTicket(w.appContext(), ticket)
	if err != nil {
		st.mu.Lock()
		st.errorText = err.Error()
		st.mu.Unlock()
		w.invalidate()
		return
	}
	token, err := auth.OpenToken(encrypted)
	if err != nil {
		st.mu.Lock()
		st.errorText = err.Error()
		st.mu.Unlock()
		w.invalidate()
		return
	}
	w.state.config.Token = token
	if err := store.Save(w.state.config); err != nil {
		w.setError(err)
		return
	}
	w.reconnectWithToken(token)
}

// loginPassword runs the email/password (and MFA) flow.
func (w *Window) loginPassword() {
	st := &w.login
	st.mu.Lock()
	if st.busy {
		st.mu.Unlock()
		return
	}
	st.busy = true
	login := trim(st.email.Text())
	password := st.password.Text()
	code := normalizeCodeInput(st.totp.Text())
	challenge := st.mfaChallenge
	stage := st.awaiting
	st.mu.Unlock()
	w.invalidate()

	go func() {
		defer func() {
			st.mu.Lock()
			st.busy = false
			st.mu.Unlock()
			w.invalidate()
		}()
		switch stage {
		case "totp", "sms":
			var (
				token string
				err   error
			)
			if stage == "totp" {
				token, err = w.state.client.MfaTotp(w.appCtx, challenge, code)
			} else {
				token, err = w.state.client.MfaSms(w.appCtx, challenge, code)
			}
			if err != nil {
				if discord.LoginRateLimitWait(err) > 0 {
					st.mu.Lock()
					st.qrStatus = err.Error()
					st.mu.Unlock()
					w.invalidate()
					return
				}
				st.mu.Lock()
				if !errors.Is(err, discord.ErrInvalidCode) {
					st.mfaChallenge = nil
					st.awaiting = ""
				}
				st.qrStatus = err.Error()
				st.mu.Unlock()
				w.invalidate()
				return
			}
			w.openTokenSession(token)
			return
		default:
			result, err := w.state.client.EmailPassword(w.appCtx, login, password)
			if err != nil {
				st.mu.Lock()
				st.qrStatus = err.Error()
				st.mu.Unlock()
				w.invalidate()
				return
			}
			switch {
			case result.Captcha:
				st.mu.Lock()
				st.qrStatus = "Discord asked for a captcha; use the QR code sign-in"
				st.mu.Unlock()
				w.invalidate()
			case result.Mfa != nil:
				method := "2FA"
				switch {
				case result.Mfa.Totp:
					method = "authenticator code"
				case result.Mfa.Sms:
					method = "SMS code"
				}
				st.mu.Lock()
				st.mfaChallenge = result.Mfa
				if result.Mfa.Sms && !result.Mfa.Totp {
					st.awaiting = "sms"
					_ = w.state.client.SendSms(w.appCtx, result.Mfa)
				} else {
					st.awaiting = "totp"
				}
				st.qrStatus = "enter the " + method
				st.mu.Unlock()
				w.invalidate()
			case result.Token != "":
				w.openTokenSession(result.Token)
			}
		}
	}()
}

// openTokenSession stores the token and switches to the main screen.
func (w *Window) openTokenSession(token string) {
	w.state.config.Token = token
	if err := store.Save(w.state.config); err != nil {
		w.setError(err)
		return
	}
	w.reconnectWithToken(token)
}

// normalizeCodeInput strips separators a phone keyboard adds around codes.
func normalizeCodeInput(code string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
}

func renderQR(content string) *image.RGBA {
	code, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return nil
	}
	grid := code.Bitmap()
	size := len(grid)
	rgba := image.NewRGBA(image.Rect(0, 0, size, size))
	for y, row := range grid {
		for x, dark := range row {
			if dark {
				rgba.Set(x, y, color.NRGBA{A: 0xff})
			}
		}
	}
	return rgba
}

// drawLogin paints the three sign-in modes.
func (w *Window) drawLogin(gtx layout.Context, th *material.Theme) {
	st := &w.login
	st.mu.Lock()
	mode := st.mode
	status := st.qrStatus
	errorText := w.state.errorText
	busy := st.busy
	mfaChallenge := st.mfaChallenge != nil
	_ = mfaChallenge
	st.mu.Unlock()

	gtx.Constraints.Min = gtx.Constraints.Max
	layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Stack{Alignment: layout.Center}.Layout(gtx,
			layout.Expanded(func(gtx layout.Context) layout.Dimensions {
				return fillRect(gtx, colSidebar, gtx.Constraints.Max)
			}),
			layout.Stacked(func(gtx layout.Context) layout.Dimensions {
				width := gtx.Dp(720)
				gtx.Constraints = layout.Exact(image.Pt(width, gtx.Constraints.Max.Y))
				return inset(gtx, 28, 20, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						rigid(func(gtx layout.Context) layout.Dimensions {
							header := material.H4(th, "privaein")
							header.Color = colText
							return header.Layout(gtx)
						}),
						rigid(spacer(4)),
						rigid(muted(th, "Sign in with your phone, your password or a token. The credentials never leave this device except to Discord and the proxy below.").Layout),
						rigid(spacer(14)),
						// Mode switch row
						rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Horizontal, Spacing: 6}.Layout(gtx,
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									if st.modeQRBtn.Clicked(gtx) {
										w.setLoginMode(modeQR)
									}
									return w.loginModeButton(gtx, th, &st.modeQRBtn, "QR code", mode == modeQR)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									if st.modePWBtn.Clicked(gtx) {
										w.setLoginMode(modePassword)
									}
									return w.loginModeButton(gtx, th, &st.modePWBtn, "Email and password", mode == modePassword)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									if st.modeTokenBtn.Clicked(gtx) {
										w.setLoginMode(modeToken)
									}
									return w.loginModeButton(gtx, th, &st.modeTokenBtn, "Token", mode == modeToken)
								}),
							)
						}),
						rigid(spacer(16)),
						rigid(func(gtx layout.Context) layout.Dimensions {
							switch mode {
							case modeQR:
								return w.drawLoginQR(gtx, th)
							case modePassword:
								return w.drawLoginPassword(gtx, th)
							default:
								return w.drawLoginToken(gtx, th)
							}
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							text := status
							if text == "" {
								text = errorText
							}
							if text == "" {
								return layout.Dimensions{}
							}
							return inset(gtx, 0, 12, func(gtx layout.Context) layout.Dimensions {
								line := material.Body2(th, text)
								line.Color = colMuted
								if errorText != "" && status == "" {
									line.Color = colWarn
								}
								return line.Layout(gtx)
							})
						}),
						// Proxy field is common to every mode.
						rigid(spacer(10)),
						rigid(func(gtx layout.Context) layout.Dimensions {
							editor := material.Editor(th, &st.proxy, "SOCKS5 proxy socks5://host:port (optional)")
							editor.TextSize = unit.Sp(14)
							return editor.Layout(gtx)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							_ = busy
							return layout.Dimensions{}
						}),
					)
				})
			}),
		)
	})
}

func (w *Window) loginModeButton(gtx layout.Context, th *material.Theme, click *widget.Clickable, label string, active bool) layout.Dimensions {
	if click.Clicked(gtx) {
		w.setLoginMode(modeFromLabel(label))
	}
	button := material.Button(th, click, label)
	if active {
		button.Background = colAccent
		button.Color = color.NRGBA{A: 0xff}
	} else {
		button.Background = colRaised
		button.Color = colMuted
	}
	return button.Layout(gtx)
}

func modeFromLabel(label string) loginMode {
	switch label {
	case "Email and password":
		return modePassword
	case "Token":
		return modeToken
	}
	return modeQR
}

func (w *Window) setLoginMode(mode loginMode) {
	st := &w.login
	st.mu.Lock()
	if st.mode == mode {
		st.mu.Unlock()
		return
	}
	st.mode = mode
	st.qrStatus = ""
	st.mu.Unlock()
	if mode == modeQR {
		w.startQrLogin()
	}
	w.invalidate()
}

// drawLoginQR renders the live QR tile and its state.
func (w *Window) drawLoginQR(gtx layout.Context, th *material.Theme) layout.Dimensions {
	st := &w.login
	st.mu.Lock()
	qrImage := st.qrImage
	scanned := st.qrScannedBy
	st.mu.Unlock()

	tile := gtx.Dp(220)
	return layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
			rigid(func(gtx layout.Context) layout.Dimensions {
				if qrImage == nil {
					return fillRect(gtx, colRaised, image.Pt(tile, tile))
				}
				size := min(tile, gtx.Dp(240))
				return drawQRImage(gtx, qrImage, size)
			}),
			rigid(spacer(10)),
			rigid(func(gtx layout.Context) layout.Dimensions {
				if scanned != "" {
					label := material.Body2(th, "scanned by "+scanned)
					label.Color = colGood
					return label.Layout(gtx)
				}
				hint := muted(th, "Discord mobile app → settings → scan QR code")
				return hint.Layout(gtx)
			}),
			rigid(spacer(6)),
			rigid(func(gtx layout.Context) layout.Dimensions {
				if st.refreshQR.Clicked(gtx) {
					w.startQrLogin()
				}
				button := material.Button(th, &st.refreshQR, "New code")
				button.Background = colRaised
				button.Color = colMuted
				return button.Layout(gtx)
			}),
		)
	})
}

// drawQRImage paints a QR bitmap as crisp tiles.
func drawQRImage(gtx layout.Context, qr *image.RGBA, size int) layout.Dimensions {
	bounds := qr.Bounds()
	dims := bounds.Dx()
	defer clip.UniformRRect(image.Rectangle{Max: image.Pt(size, size)}, gtx.Dp(8)).Push(gtx.Ops).Pop()
	paint.Fill(gtx.Ops, color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff})
	cell := size / dims
	for y := 0; y < dims; y++ {
		for x := 0; x < dims; x++ {
			r, g, b, _ := qr.At(x, y).RGBA()
			if r+g+b > 3*0x8000 {
				continue
			}
			paint.FillShape(gtx.Ops, color.NRGBA{A: 0xff},
				clip.Rect(image.Rectangle{
					Min: image.Pt(x*cell, y*cell),
					Max: image.Pt((x+1)*cell, (y+1)*cell),
				}).Op())
		}
	}
	return layout.Dimensions{Size: image.Pt(size, size)}
}

// drawLoginPassword shows the credentials form, or the MFA code field.
func (w *Window) drawLoginPassword(gtx layout.Context, th *material.Theme) layout.Dimensions {
	st := &w.login
	st.mu.Lock()
	awaiting := st.awaiting
	mfaChallenge := st.mfaChallenge
	st.mu.Unlock()

	rows := []layout.FlexChild{}
	if awaiting == "totp" || awaiting == "sms" {
		rows = append(rows,
			rigid(func(gtx layout.Context) layout.Dimensions {
				editor := material.Editor(th, &st.totp, "Code from the authenticator / SMS")
				editor.TextSize = unit.Sp(15)
				return editor.Layout(gtx)
			}),
			rigid(spacer(12)),
			rigid(func(gtx layout.Context) layout.Dimensions {
				if st.mfaSubmit.Clicked(gtx) {
					w.loginPassword()
				}
				button := material.Button(th, &st.mfaSubmit, "Confirm")
				button.Background = colAccent
				return button.Layout(gtx)
			}),
		)
		if awaiting == "sms" && mfaChallenge != nil {
			rows = append(rows,
				rigid(func(gtx layout.Context) layout.Dimensions {
					if st.smsBtn.Clicked(gtx) {
						go func() {
							if err := w.state.client.SendSms(w.appCtx, mfaChallenge); err != nil {
								w.setError(err)
							}
						}()
					}
					button := material.Button(th, &st.smsBtn, "Send the code by SMS")
					button.Background = colRaised
					button.Color = colMuted
					return button.Layout(gtx)
				}),
			)
		}
	} else {
		rows = append(rows,
			rigid(func(gtx layout.Context) layout.Dimensions {
				editor := material.Editor(th, &st.email, "Email")
				editor.TextSize = unit.Sp(15)
				return editor.Layout(gtx)
			}),
			rigid(spacer(10)),
			rigid(func(gtx layout.Context) layout.Dimensions {
				editor := material.Editor(th, &st.password, "Password")
				editor.TextSize = unit.Sp(15)
				return editor.Layout(gtx)
			}),
			rigid(spacer(12)),
			rigid(func(gtx layout.Context) layout.Dimensions {
				if st.connectBtn.Clicked(gtx) {
					go w.loginPassword()
				}
				button := material.Button(th, &st.connectBtn, "Sign in")
				button.Background = colAccent
				return button.Layout(gtx)
			}),
		)
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
}

// drawLoginToken keeps the direct token path.
func (w *Window) drawLoginToken(gtx layout.Context, th *material.Theme) layout.Dimensions {
	st := &w.login
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		rigid(func(gtx layout.Context) layout.Dimensions {
			editor := material.Editor(th, &st.token, "Account token")
			editor.TextSize = unit.Sp(15)
			return editor.Layout(gtx)
		}),
		rigid(spacer(12)),
		rigid(func(gtx layout.Context) layout.Dimensions {
			if st.connectBtn.Clicked(gtx) {
				w.connectWithTokenForm()
			}
			button := material.Button(th, &st.connectBtn, "Connect")
			button.Background = colAccent
			return button.Layout(gtx)
		}),
	)
}

// connectWithTokenForm applies the token from the login form.
func (w *Window) connectWithTokenForm() {
	st := &w.login
	token, err := discord.NormalizeToken(st.token.Text())
	if err != nil {
		w.state.mu.Lock()
		w.state.errorText = err.Error()
		w.state.mu.Unlock()
		w.invalidate()
		return
	}
	proxyURL := trim(st.proxy.Text())
	if _, _, _, err := resolveProxy(proxyURL); err != nil {
		w.setError(err)
		return
	}
	w.state.config.Token = token
	if err := store.Save(w.state.config); err != nil {
		w.setError(err)
		return
	}
	w.applyProxy(proxyURL)
	w.reconnectWithToken(token)
}
