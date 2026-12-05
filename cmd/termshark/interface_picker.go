package main

import (
	"fmt"
	"os"

	"github.com/gcla/gowid"
	"github.com/gcla/gowid/widgets/button"
	"github.com/gcla/gowid/widgets/list"
	"github.com/gcla/gowid/widgets/pile"
	"github.com/gcla/gowid/widgets/styled"
	"github.com/gcla/gowid/widgets/text"
	"github.com/0x0FACED/termshark/v2"
	"github.com/0x0FACED/termshark/v2/pkg/system"
	"github.com/0x0FACED/termshark/v2/ui/btui"
	"github.com/gdamore/tcell/v2"
	log "github.com/sirupsen/logrus"
)

// Release the picker screen before starting capture, so extcap can prompt on the terminal.
func pickCaptureInterface(uiMode string, tty string, darkMode bool, interfaces []termshark.CaptureInterface, signals <-chan os.Signal) (termshark.CaptureInterface, bool, error) {
	if uiMode != "gowid" {
		return btui.PickCaptureInterface(tty, interfaces, darkMode, signals)
	}
	return pickCaptureInterfaceGowid(tty, interfaces, signals)
}

func pickCaptureInterfaceGowid(tty string, interfaces []termshark.CaptureInterface, signals <-chan os.Signal) (termshark.CaptureInterface, bool, error) {
	var selected termshark.CaptureInterface
	done := false
	rows := make([]gowid.IWidget, 0, len(interfaces))
	for _, iface := range interfaces {
		iface := iface
		label := fmt.Sprintf("%d. %s", iface.Index, iface.Name)
		if iface.Description != "" {
			label += " (" + iface.Description + ")"
		}
		row := button.NewBare(text.New(label, text.Options{Wrap: text.WrapClip}))
		row.OnClick(gowid.MakeWidgetCallback("select-interface", func(gowid.IApp, gowid.IWidget) {
			selected, done = iface, true
		}))
		rows = append(rows, styled.NewFocus(row, gowid.MakeStyledAs(gowid.StyleReverse)))
	}

	view := pile.NewFlow(
		text.New("Select a capture interface  (Up/Down, Enter to capture, Esc to cancel)", text.Options{Wrap: text.WrapClip}),
		&gowid.ContainerWidget{IWidget: list.New(list.NewSimpleListWalker(rows)), D: gowid.RenderWithWeight{W: 1}},
	)
	app, err := gowid.NewApp(gowid.AppArgs{View: view, Tty: tty, Log: log.StandardLogger()})
	if err != nil {
		return selected, false, err
	}

	events := make(chan tcell.Event)
	stop := make(chan struct{})
	go app.GetScreen().ChannelEvents(events, stop)
	defer func() {
		close(stop)
		for range events {
		}
		app.Close()
	}()

	unhandled := gowid.UnhandledInputFunc(func(gowid.IApp, interface{}) bool { return false })
	app.RedrawTerminal()
	for !done {
		select {
		case sig := <-signals:
			if !system.IsSigCont(sig) && !system.IsSigUSR1(sig) && !system.IsSigUSR2(sig) {
				return selected, false, nil
			}
		case event, ok := <-events:
			if !ok {
				return selected, false, fmt.Errorf("terminal disconnected")
			}
			switch event := event.(type) {
			case *tcell.EventKey:
				if event.Key() == tcell.KeyEsc || event.Key() == tcell.KeyCtrlC {
					return selected, false, nil
				}
			case *tcell.EventError:
				return selected, false, event
			}
			app.HandleTCellEvent(event, unhandled)
		}
	}
	return selected, true, nil
}
