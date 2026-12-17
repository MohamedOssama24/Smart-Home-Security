package cli

import (
	"flag"
	"fmt"
	"io"

	"shsc/agent/internal/identity"
	"shsc/agent/internal/scan"
)

const messagesUsage = `usage: shsc-agent messages <enable|disable|show> [--state-dir DIR]

Messages shown on the devices (M25, ADR-084) are disabled by default. When enabled, the agent
delivers the messages sent from the dashboard, and only through the notify services of the Home
Assistant configured with "shsc-agent homeassistant set" (TVs, phones with the Companion app…).
Each message is a job signed by the backend; Home Assistant must be in an authorized network.
Restart the agent after a change.
`

func runMessages(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, messagesUsage)
		return ExitUsage
	}
	cmd := args[0]
	fs := flag.NewFlagSet("messages "+cmd, flag.ContinueOnError)
	stateDir := stateDirFlag(fs)
	if !parse(fs, args[1:], stderr) {
		return ExitUsage
	}
	store := identity.Store{Dir: *stateDir}
	cfg, err := scan.LoadControl(store)
	if err != nil {
		return fail(stderr, "messages", err)
	}
	switch cmd {
	case "show":
		state := "disabled (read-only)"
		if cfg.Messages {
			state = "enabled"
		}
		fmt.Fprintf(stdout, "messages to the devices: %s\n", state)
		if cfg.Messages && scan.DeviceControl(store) == nil {
			fmt.Fprintln(stdout, "Home Assistant is not configured: no device can receive messages")
		}
		return ExitOK
	case "enable", "disable":
		cfg.Messages = cmd == "enable"
		if err := scan.SaveControl(store, cfg); err != nil {
			return fail(stderr, "messages", err)
		}
		fmt.Fprintf(stdout, "messages to the devices %sd; restart the agent to apply\n", cmd)
		return ExitOK
	}
	fmt.Fprint(stderr, messagesUsage)
	return ExitUsage
}
