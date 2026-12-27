package gui

import (
	"image"
	"image/color"
	"strings"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/n3xumc0r3/privaein/internal/discord"
	"github.com/n3xumc0r3/privaein/internal/privacy"
)

// Serein-like dark palette.
var (
	colBg      = color.NRGBA{R: 0x14, G: 0x16, B: 0x1b, A: 0xff}
	colSidebar = color.NRGBA{R: 0x1a, G: 0x1d, B: 0x24, A: 0xff}
	colRaised  = color.NRGBA{R: 0x22, G: 0x26, B: 0x30, A: 0xff}
	colText    = color.NRGBA{R: 0xe6, G: 0xe9, B: 0xf0, A: 0xff}
	colMuted   = color.NRGBA{R: 0x8a, G: 0x91, B: 0xa2, A: 0xff}
	colAccent  = color.NRGBA{R: 0x58, G: 0x65, B: 0xf2, A: 0xff}
	colGood    = color.NRGBA{R: 0x3b, G: 0xa5, B: 0x5f, A: 0xff}
	colWarn    = color.NRGBA{R: 0xd8, G: 0x83, B: 0x4f, A: 0xff}
)

// draw renders one frame.
func (w *Window) draw(gtx layout.Context) {
	th := material.NewTheme()
	th.Palette = material.Palette{
		Fg:         colText,
		Bg:         colBg,
		ContrastBg: colAccent,
		ContrastFg: color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff},
	}
	th.TextSize = unit.Sp(15)
	w.handleEvents(gtx)
	fillRect(gtx, colBg, gtx.Constraints.Max)
	w.state.mu.Lock()
	current := w.state.screen
	w.state.mu.Unlock()
	if current == screenLogin {
		w.drawLogin(gtx, th)
	} else {
		w.drawMain(gtx, th)
	}
	if w.wid.showContacts {
		w.drawContacts(gtx, th)
	}
}

// fillRect paints one rectangle of color.
func fillRect(gtx layout.Context, c color.NRGBA, size image.Point) layout.Dimensions {
	defer clip.UniformRRect(image.Rectangle{Max: size}, 0).Push(gtx.Ops).Pop()
	paint.Fill(gtx.Ops, c)
	return layout.Dimensions{Size: size}
}

// drawLogin shows token and proxy fields when no token is stored yet.
func (w *Window) drawLogin(gtx layout.Context, th *material.Theme) {
	wid := &w.wid
	if wid.loginToken.Text() == "" && w.state.config.Token != "" {
		wid.loginToken.SetText(w.state.config.Token)
	}
	if wid.loginProxy.Text() == "" && w.state.config.SOCKS5 != "" {
		wid.loginProxy.SetText(w.state.config.SOCKS5)
	}
	gtx.Constraints.Min = gtx.Constraints.Max
	layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Stack{Alignment: layout.Center}.Layout(gtx,
			layout.Expanded(func(gtx layout.Context) layout.Dimensions {
				return fillRect(gtx, colRaised, gtx.Constraints.Max)
			}),
			layout.Stacked(func(gtx layout.Context) layout.Dimensions {
				width := gtx.Dp(420)
				gtx.Constraints = layout.Exact(image.Pt(width, gtx.Constraints.Max.Y))
				return inset(gtx, 24, 20, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						rigid(material.H4(th, "privaein").Layout),
						rigid(spacer(6)),
						rigid(muted(th, "Sign in with your existing account token. The token and the age key stay in ~/.config/privaein.").Layout),
						rigid(spacer(12)),
						rigid(material.Editor(th, &wid.loginToken, "Account token").Layout),
						rigid(spacer(10)),
						rigid(material.Editor(th, &wid.loginProxy, "SOCKS5 proxy socks5://host:port (optional)").Layout),
						rigid(spacer(14)),
						rigid(func(gtx layout.Context) layout.Dimensions {
							if wid.loginButton.Clicked(gtx) {
								w.login()
							}
							button := material.Button(th, &wid.loginButton, "Connect")
							button.Background = colAccent
							return button.Layout(gtx)
						}),
						layout.Rigid(func(gtx layout.Context) layout.Dimensions {
							w.state.mu.Lock()
							errorText := w.state.errorText
							w.state.mu.Unlock()
							if errorText == "" {
								return layout.Dimensions{}
							}
							return inset(gtx, 0, 10, func(gtx layout.Context) layout.Dimensions {
								warn := material.Body2(th, errorText)
								warn.Color = colWarn
								return warn.Layout(gtx)
							})
						}),
					)
				})
			}),
		)
	})
}

// login applies the login form and starts the session.
func (w *Window) login() {
	state := &w.state
	token := trim(w.wid.loginToken.Text())
	if token == "" {
		state.mu.Lock()
		state.errorText = "a token is required"
		state.mu.Unlock()
		w.invalidate()
		return
	}
	proxyURL := trim(w.wid.loginProxy.Text())
	addr, user, pass, err := resolveProxy(proxyURL)
	if err != nil {
		w.setError(err)
		return
	}
	state.config.Token = token
	state.config.SOCKS5 = proxyURL
	if err := saveConfig(state.config); err != nil {
		w.setError(err)
		return
	}
	state.mu.Lock()
	state.socks, state.sockUser, state.sockPass = addr, user, pass
	state.client = discord.NewClient(discord.Options{
		Token:      token,
		SOCKS5Addr: addr,
		SOCKSUser:  user,
		SOCKSPass:  pass,
	})
	state.screen = screenMain
	state.status = "connecting…"
	state.errorText = ""
	state.mu.Unlock()
	w.startSession()
}

// drawMain paints sidebar + chat column + composer.
func (w *Window) drawMain(gtx layout.Context, th *material.Theme) {
	layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			width := gtx.Dp(sidebarWidth)
			gtx.Constraints = layout.Exact(image.Pt(width, gtx.Constraints.Max.Y))
			return w.drawSidebar(gtx, th)
		}),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			return w.drawChat(gtx, th)
		}),
	)
}

func (w *Window) drawSidebar(gtx layout.Context, th *material.Theme) layout.Dimensions {
	wid := &w.wid
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		rigid(func(gtx layout.Context) layout.Dimensions {
			return inset(gtx, 16, 12, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					rigid(func(gtx layout.Context) layout.Dimensions {
						title := material.H6(th, "privaein")
						title.Color = colText
						return title.Layout(gtx)
					}),
					rigid(spacer(2)),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						w.state.mu.Lock()
						status := w.state.status
						pubkey := w.state.pubkey
						w.state.mu.Unlock()
						label := status
						if len(pubkey) > 24 {
							label += " · " + pubkey[:24] + "…"
						}
						caption := material.Body2(th, label)
						caption.Color = colMuted
						caption.TextSize = unit.Sp(12)
						return caption.Layout(gtx)
					}),
				)
			})
		}),
		rigid(func(gtx layout.Context) layout.Dimensions { return divider(gtx) }),
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			w.state.mu.Lock()
			rows := append([]channelRow(nil), w.state.rows...)
			current := w.state.current
			w.state.mu.Unlock()
			w.wid.rowClicksMu.Lock()
			if w.wid.rowClicks == nil {
				w.wid.rowClicks = map[string]*widget.Clickable{}
			}
			w.wid.rowClicksMu.Unlock()
			wid.rowsList.Axis = layout.Vertical
			return material.List(th, &wid.rowsList).Layout(gtx, len(rows), func(gtx layout.Context, index int) layout.Dimensions {
				row := rows[index]
				w.wid.rowClicksMu.Lock()
				click, ok := w.wid.rowClicks[row.channel.ID]
				if !ok {
					click = &widget.Clickable{}
					w.wid.rowClicks[row.channel.ID] = click
				}
				w.wid.rowClicksMu.Unlock()
				selected := row.channel.ID == current
				background := color.NRGBA{}
				if selected {
					background = colRaised
				}
				return layout.Stack{Alignment: layout.Center}.Layout(gtx,
					layout.Expanded(func(gtx layout.Context) layout.Dimensions {
						if click.Clicked(gtx) {
							go w.selectChannel(row)
						}
						return fillRect(gtx, background, gtx.Constraints.Max)
					}),
					layout.Stacked(func(gtx layout.Context) layout.Dimensions {
						return inset(gtx, 12, 7, func(gtx layout.Context) layout.Dimensions {
							label := material.Body1(th, row.label)
							if selected {
								label.Color = colText
							} else {
								label.Color = colMuted
							}
							label.TextSize = unit.Sp(14)
							return label.Layout(gtx)
						})
					}),
				)
			})
		}),
		rigid(func(gtx layout.Context) layout.Dimensions { return divider(gtx) }),
		rigid(func(gtx layout.Context) layout.Dimensions {
			return inset(gtx, 12, 10, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					rigid(func(gtx layout.Context) layout.Dimensions {
						if wid.contacts.Clicked(gtx) {
							wid.showContacts = !wid.showContacts
							w.invalidate()
						}
						button := material.Button(th, &wid.contacts, "Encryption contacts")
						button.Background = colRaised
						button.Color = colText
						return button.Layout(gtx)
					}),
					rigid(spacer(6)),
					rigid(func(gtx layout.Context) layout.Dimensions {
						if wid.refresh.Clicked(gtx) {
							go w.loadChannels()
						}
						button := material.Button(th, &wid.refresh, "Reload channels")
						button.Background = colRaised
						button.Color = colMuted
						return button.Layout(gtx)
					}),
				)
			})
		}),
	)
}

func (w *Window) drawChat(gtx layout.Context, th *material.Theme) layout.Dimensions {
	wid := &w.wid
	w.state.mu.Lock()
	label := w.state.currentLabel
	autoenc := w.state.autoenc
	hasChannel := w.state.current != ""
	voiceStatus := w.state.voiceStatus
	transport := w.state.transport
	errorText := w.state.errorText
	w.state.mu.Unlock()

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Header
		rigid(func(gtx layout.Context) layout.Dimensions {
			return inset(gtx, 16, 10, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						header := material.H6(th, or(label, "pick a conversation"))
						header.Color = colText
						return header.Layout(gtx)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						if !hasChannel {
							return layout.Dimensions{}
						}
						if wid.toggleAE.Clicked(gtx) {
							w.toggleAutoEnc()
						}
						chip := material.Button(th, &wid.toggleAE, autoencLabel(autoenc))
						if autoenc {
							chip.Background = colGood
							chip.Color = color.NRGBA{A: 0xff}
						} else {
							chip.Background = colRaised
							chip.Color = colMuted
						}
						return chip.Layout(gtx)
					}),
				)
			})
		}),
		rigid(func(gtx layout.Context) layout.Dimensions { return divider(gtx) }),
		// Voice or error status line
		layout.Rigid(func(gtx layout.Context) layout.Dimensions {
			w.state.mu.Lock()
			text := voiceStatus
			if text == "" {
				text = errorText
			}
			inCall := w.state.call != nil
			w.state.mu.Unlock()
			if text == "" && !inCall {
				return layout.Dimensions{}
			}
			c := colMuted
			switch {
			case errorText != "" && voiceStatus == "":
				c = colWarn
			case strings.Contains(voiceStatus, "media up") || strings.Contains(voiceStatus, "call up"):
				c = colGood
			}
			return inset(gtx, 16, 6, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: 8}.Layout(gtx,
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						line := material.Body2(th, text)
						line.Color = c
						line.TextSize = unit.Sp(13)
						return line.Layout(gtx)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						if !inCall {
							return layout.Dimensions{}
						}
						return layout.Flex{Axis: layout.Horizontal, Spacing: 6}.Layout(gtx,
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if wid.muteBtn.Clicked(gtx) {
									w.toggleMute()
								}
								w.state.mu.Lock()
								muted := w.state.call != nil && w.state.call.Muted()
								w.state.mu.Unlock()
								button := material.Button(th, &wid.muteBtn, muteButtonLabel(muted))
								button.Background = colRaised
								if muted {
									button.Color = colWarn
								} else {
									button.Color = colText
								}
								return button.Layout(gtx)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if wid.deafenBtn.Clicked(gtx) {
									w.toggleDeafen()
								}
								w.state.mu.Lock()
								deafened := w.state.call != nil && w.state.call.Deafened()
								w.state.mu.Unlock()
								button := material.Button(th, &wid.deafenBtn, deafenButtonLabel(deafened))
								button.Background = colRaised
								if deafened {
									button.Color = colWarn
								} else {
									button.Color = colText
								}
								return button.Layout(gtx)
							}),
							layout.Rigid(func(gtx layout.Context) layout.Dimensions {
								if wid.leaveBtn.Clicked(gtx) {
									w.leaveCall()
								}
								button := material.Button(th, &wid.leaveBtn, "leave")
								button.Background = colWarn
								button.Color = color.NRGBA{A: 0xff}
								return button.Layout(gtx)
							}),
						)
					}),
				)
			})
		}),
		// Timeline
		layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
			if transport != nil {
				transport.StartDrain()
			}
			w.state.mu.Lock()
			transcript := append([]message(nil), w.state.transcript...)
			w.state.mu.Unlock()
			if len(transcript) == 0 {
				return inset(gtx, 16, 12, func(gtx layout.Context) layout.Dimensions {
					hint := muted(th, "No messages yet. Encrypted blocks your key opens are shown as plaintext.")
					return hint.Layout(gtx)
				})
			}
			wid.chatList.Axis = layout.Vertical
			return material.List(th, &wid.chatList).Layout(gtx, len(transcript), func(gtx layout.Context, index int) layout.Dimensions {
				item := transcript[index]
				return inset(gtx, 16, 5, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						rigid(func(gtx layout.Context) layout.Dimensions {
							head := item.author + "  " + shortTime(item.time)
							if item.encrypted {
								head = "🔒 " + head
							}
							author := material.Body2(th, head)
							author.Color = colAccent
							author.TextSize = unit.Sp(12)
							return author.Layout(gtx)
						}),
						rigid(func(gtx layout.Context) layout.Dimensions {
							line := material.Body1(th, item.content)
							line.Color = colText
							return line.Layout(gtx)
						}),
					)
				})
			})
		}),
		// Composer
		rigid(func(gtx layout.Context) layout.Dimensions { return divider(gtx) }),
		rigid(func(gtx layout.Context) layout.Dimensions {
			return inset(gtx, 12, 10, func(gtx layout.Context) layout.Dimensions {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: 8}.Layout(gtx,
					layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
						w.state.mu.Lock()
						channel := w.state.current
						autoenc := w.state.autoenc
						w.state.mu.Unlock()
						editor := material.Editor(th, &wid.editor, composerHint(channel != "", autoenc))
						editor.TextSize = unit.Sp(15)
						return editor.Layout(gtx)
					}),
					layout.Rigid(func(gtx layout.Context) layout.Dimensions {
						if wid.send.Clicked(gtx) {
							w.send()
						}
						send := material.Button(th, &wid.send, "Send")
						send.Background = colAccent
						return send.Layout(gtx)
					}),
				)
			})
		}),
	)
}

// drawContacts overlays the contacts editor.
func (w *Window) drawContacts(gtx layout.Context, th *material.Theme) {
	wid := &w.wid
	w.state.mu.Lock()
	contacts := append([]privacy.Contact(nil), w.state.ring.Contacts...)
	pubkey := w.state.pubkey
	w.state.mu.Unlock()

	gtx.Constraints.Max.Y = gtx.Dp(560)
	layout.Center.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return layout.Stack{Alignment: layout.Center}.Layout(gtx,
			layout.Expanded(func(gtx layout.Context) layout.Dimensions {
				return fillRect(gtx, colSidebar, gtx.Constraints.Max)
			}),
			layout.Stacked(func(gtx layout.Context) layout.Dimensions {
				width := gtx.Dp(560)
				gtx.Constraints = layout.Exact(image.Pt(width, gtx.Constraints.Max.Y))
				return inset(gtx, 20, 16, func(gtx layout.Context) layout.Dimensions {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						rigid(func(gtx layout.Context) layout.Dimensions {
							header := material.H5(th, "Encryption contacts")
							header.Color = colText
							return header.Layout(gtx)
						}),
						rigid(spacer(4)),
						rigid(muted(th, "This device's age key (share it with contacts):").Layout),
						rigid(func(gtx layout.Context) layout.Dimensions {
							keyLabel := material.Body2(th, pubkey)
							keyLabel.Color = colGood
							keyLabel.TextSize = unit.Sp(13)
							return keyLabel.Layout(gtx)
						}),
						rigid(spacer(12)),
						rigid(func(gtx layout.Context) layout.Dimensions {
							return layout.Flex{Axis: layout.Horizontal, Spacing: 8}.Layout(gtx,
								layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
									return material.Editor(th, &wid.contactName, "Contact name").Layout(gtx)
								}),
								layout.Flexed(3, func(gtx layout.Context) layout.Dimensions {
									return material.Editor(th, &wid.contactKey, "age1… key").Layout(gtx)
								}),
								layout.Rigid(func(gtx layout.Context) layout.Dimensions {
									if wid.addContact.Clicked(gtx) {
										w.addContact()
									}
									button := material.Button(th, &wid.addContact, "Add")
									button.Background = colAccent
									return button.Layout(gtx)
								}),
							)
						}),
						rigid(spacer(12)),
						layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
							wid.contactList.Axis = layout.Vertical
							count := len(contacts)
							return material.List(th, &wid.contactList).Layout(gtx, count, func(gtx layout.Context, index int) layout.Dimensions {
								contact := contacts[index]
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: 8}.Layout(gtx,
									layout.Flexed(1, func(gtx layout.Context) layout.Dimensions {
										name := material.Body1(th, contact.Name)
										name.Color = colText
										return name.Layout(gtx)
									}),
									layout.Flexed(3, func(gtx layout.Context) layout.Dimensions {
										key := material.Body2(th, contact.Recipient)
										key.Color = colMuted
										key.TextSize = unit.Sp(12)
										return key.Layout(gtx)
									}),
									layout.Rigid(func(gtx layout.Context) layout.Dimensions {
										w.wid.rowClicksMu.Lock()
										rowClick, stored := w.wid.rowClicks["contact:"+contact.Name]
										if !stored {
											rowClick = &widget.Clickable{}
											w.wid.rowClicks["contact:"+contact.Name] = rowClick
										}
										w.wid.rowClicksMu.Unlock()
										if rowClick.Clicked(gtx) {
											w.removeContact(contact.Name)
										}
										button := material.Button(th, rowClick, "Remove")
										button.Background = colRaised
										return button.Layout(gtx)
									}),
								)
							})
						}),
						rigid(func(gtx layout.Context) layout.Dimensions {
							if wid.closeDialog.Clicked(gtx) {
								wid.showContacts = false
								w.invalidate()
							}
							button := material.Button(th, &wid.closeDialog, "Close")
							button.Background = colRaised
							return button.Layout(gtx)
						}),
					)
				})
			}),
		)
	})
}

// handleEvents processes editor submits and the Escape shortcut.
func (w *Window) handleEvents(gtx layout.Context) {
	for {
		event, ok := w.wid.editor.Update(gtx)
		if !ok {
			break
		}
		if _, isSubmit := event.(widget.SubmitEvent); isSubmit {
			w.send()
		}
	}
	for {
		event, ok := w.wid.loginToken.Update(gtx)
		if !ok {
			break
		}
		if _, isSubmit := event.(widget.SubmitEvent); isSubmit {
			w.login()
		}
	}
	for {
		event, ok := gtx.Source.Event(key.Filter{Name: key.NameEscape})
		if !ok {
			break
		}
		if _, isKey := event.(key.Event); isKey && w.wid.showContacts {
			w.wid.showContacts = false
			w.invalidate()
		}
	}
}

func (w *Window) toggleAutoEnc() {
	w.state.mu.Lock()
	channel := w.state.current
	on := !w.state.autoenc
	w.state.autoenc = on
	w.state.ring.SetAutoEncrypt(channel, on)
	err := w.state.ring.Save()
	w.state.mu.Unlock()
	if err != nil {
		w.setError(err)
	}
	w.invalidate()
}

func (w *Window) addContact() {
	w.state.mu.Lock()
	err := w.state.ring.AddContact(trim(w.wid.contactName.Text()), trim(w.wid.contactKey.Text()))
	if err == nil {
		err = w.state.ring.Save()
	}
	w.state.mu.Unlock()
	if err != nil {
		w.setError(err)
		return
	}
	w.wid.contactName.SetText("")
	w.wid.contactKey.SetText("")
	w.invalidate()
}

func (w *Window) removeContact(name string) {
	w.state.mu.Lock()
	w.state.ring.RemoveContact(name)
	err := w.state.ring.Save()
	w.state.mu.Unlock()
	if err != nil {
		w.setError(err)
	}
	w.invalidate()
}

// small layout helpers.

func rigid(w layout.Widget) layout.FlexChild { return layout.Rigid(w) }

func inset(gtx layout.Context, x, y int, inner layout.Widget) layout.Dimensions {
	return layout.Inset{
		Left: unit.Dp(x), Right: unit.Dp(x), Top: unit.Dp(y), Bottom: unit.Dp(y),
	}.Layout(gtx, inner)
}

func spacer(dp int) layout.Widget {
	return func(gtx layout.Context) layout.Dimensions {
		return layout.Dimensions{Size: image.Pt(0, gtx.Dp(unit.Dp(dp)))}
	}
}

func divider(gtx layout.Context) layout.Dimensions {
	size := image.Pt(gtx.Constraints.Max.X, max(gtx.Dp(1), 1))
	fillRect(gtx, colRaised, size)
	return layout.Dimensions{Size: size}
}

func muted(th *material.Theme, text string) material.LabelStyle {
	label := material.Body1(th, text)
	label.Color = colMuted
	return label
}

func or(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func trim(value string) string { return strings.TrimSpace(value) }

func composerHint(hasChannel, autoenc bool) string {
	if !hasChannel {
		return "Select a conversation in the sidebar"
	}
	if autoenc {
		return "Encrypted message (age) — every send is sealed"
	}
	return "Message"
}

func autoencLabel(on bool) string {
	if on {
		return "🔒 auto-encrypt on"
	}
	return "🔒 auto-encrypt off"
}

func muteButtonLabel(muted bool) string {
	if muted {
		return "unmute 🎙"
	}
	return "mute 🎙"
}

func deafenButtonLabel(deafened bool) string {
	if deafened {
		return "undeafen 🎧"
	}
	return "deafen 🎧"
}

func shortTime(stamp string) string {
	if len(stamp) >= 16 {
		return stamp[11:16]
	}
	return stamp
}
