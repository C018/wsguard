package main

import (
	"regexp"
	"strings"

	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/tailscale/walk"
	. "github.com/tailscale/walk/declarative"
)

// editor is the dialog that changes a configuration as text.
type editor struct {
	*walk.Dialog
	name, key *walk.LineEdit
	text      *walk.TextEdit
	save      *walk.PushButton
	cancel    *walk.PushButton
}

// edit lets the user change a configuration, and saves it. An empty name means a
// new tunnel. It returns the name that the tunnel has now.
func (w *window) edit(old, text string) (name string, ok bool) {
	e := &editor{}
	title := "编辑隧道"
	if old == "" {
		title = "新建隧道"
	}
	save := func() {
		name = strings.TrimSpace(e.name.Text())
		text := strings.TrimRight(strings.ReplaceAll(e.text.Text(), "\r\n", "\n"), "\n") + "\n"
		if err := w.store.write(old, name, text); err != nil {
			w.message(e, err.Error(), walk.MsgBoxIconError)
			return
		}
		e.Accept()
	}
	err := Dialog{
		AssignTo:     &e.Dialog,
		CancelButton: &e.cancel,
		Title:        title,
		Icon:         w.icons[iconActive],
		Font:         font,
		MinSize:      Size{Width: 520, Height: 460},
		Layout:       VBox{},
		Children: []Widget{
			Composite{Layout: Grid{Columns: 2, MarginsZero: true}, Children: []Widget{
				Label{Text: "名称(&N)："}, LineEdit{AssignTo: &e.name, Text: old},
				Label{Text: "公钥："}, LineEdit{AssignTo: &e.key, ReadOnly: true, Text: publicKey(text)},
			}},
			TextEdit{
				AssignTo: &e.text, Text: strings.ReplaceAll(text, "\n", "\r\n"), Font: Font{Family: "Consolas", PointSize: 10},
				HScroll: true, VScroll: true, MaxLength: 1 << 20,
				OnTextChanged: func() { setText(e.key, publicKey(e.text.Text())) },
			},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &e.save, Text: "保存(&S)", OnClicked: save},
				PushButton{AssignTo: &e.cancel, Text: "取消", OnClicked: func() { e.Cancel() }},
			}},
		},
	}.Create(w)
	if err != nil {
		w.report(err)
		return "", false
	}
	w.editor = e
	defer func() { w.editor = nil }()
	return name, e.Run() == walk.DlgCmdOK
}

var privateKeyLine = regexp.MustCompile(`(?im)^[ \t]*PrivateKey[ \t]*=[ \t]*([A-Za-z0-9+/=]+)`)

// publicKey returns the public key that belongs to the private key in a
// configuration, which does not need to be complete.
func publicKey(text string) string {
	m := privateKeyLine.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	priv, _ := config.ParseKey(m[1])
	return config.FormatKey(config.PublicKey(priv))
}

// newConfig returns the start of a configuration, with a new key.
func newConfig() string {
	return "[Interface]\nPrivateKey = " + config.FormatKey(config.NewKey()) + `
Address = 10.9.0.2/24
Token = 
DNS = 1.1.1.1

[Peer]
PublicKey = 
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = wss://vpn.example.com/tunnel
PersistentKeepalive = 25
`
}
