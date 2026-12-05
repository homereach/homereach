package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"

	"rsc.io/qr"
)

// banner prints the tunnel's URL once browsers can open it without a warning, with a QR code and a
// clipboard copy when a person is watching the terminal.
type banner struct {
	target string
	mu     sync.Mutex
	shown  bool
}

func (b *banner) online(host string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shown {
		fmt.Printf("online again: https://%s\n", host)
	} else {
		fmt.Println("connected to the relay, getting a public certificate…")
	}
}

func (b *banner) public(host string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shown {
		return
	}
	b.shown = true
	url := "https://" + host
	fmt.Printf("\nonline: %s → %s\n", url, b.target)
	if !isTerminal() {
		return
	}
	if code, err := qr.Encode(url, qr.L); err == nil {
		fmt.Print(qrText(code))
	}
	if copyToClipboard(url) == nil {
		fmt.Println("(URL copied to the clipboard)")
	}
	fmt.Println()
}

func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// qrText draws the code with half blocks, two modules per character cell, in black on white whatever the
// terminal's theme: phone cameras need dark modules on a light background.
func qrText(code *qr.Code) string {
	const quiet = 2
	var sb strings.Builder
	dark := func(x, y int) bool { return code.Black(x, y) } // false outside the code: the quiet zone
	for y := -quiet; y < code.Size+quiet; y += 2 {
		sb.WriteString("\x1b[30;47m")
		for x := -quiet; x < code.Size+quiet; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				sb.WriteString("█")
			case top:
				sb.WriteString("▀")
			case bottom:
				sb.WriteString("▄")
			default:
				sb.WriteString(" ")
			}
		}
		sb.WriteString("\x1b[0m\n")
	}
	return sb.String()
}

func copyToClipboard(s string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "windows":
		cmd = exec.Command("clip")
	default:
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			cmd = exec.Command("wl-copy")
		} else if os.Getenv("DISPLAY") != "" {
			cmd = exec.Command("xclip", "-selection", "clipboard")
		} else {
			return fmt.Errorf("no clipboard")
		}
	}
	cmd.Stdin = strings.NewReader(s)
	return cmd.Run()
}
