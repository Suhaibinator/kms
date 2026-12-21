package cli

import (
	"fmt"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
)

func (c *CLI) cmdIdentityExternalMTLS(args []string) int {
	fs := c.newFlags("identity external-mtls")
	cf := addConnFlags(c, fs)
	c.setUsage(fs, "admin identity external-mtls NAME enable|disable [flags]",
		"Allow or block external CA mappings for an existing client. This leaves its local credentials unchanged.", false)
	if !c.parseFlags(fs, args) || !c.rejectExtraPositionals(2) {
		return exitUsage
	}
	pos := c.args()
	if len(pos) != 2 || pos[0] == "" || (pos[1] != "enable" && pos[1] != "disable") {
		return c.failUsage("identity external-mtls requires NAME and enable or disable")
	}
	name, enabled := pos[0], pos[1] == "enable"
	conn, err := c.dialConn(cf)
	if err != nil {
		return c.failErr("", err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := callContext()
	defer cancel()
	_, err = kmsv1.NewAdminServiceClient(conn).SetIdentityExternalMTLS(cf.authCtx(ctx), &kmsv1.SetIdentityExternalMTLSRequest{
		Name: name, Enabled: &enabled,
	})
	if err != nil {
		return c.failErr("identity external-mtls", err)
	}
	if c.jsonOutput() {
		return c.printJSON(struct {
			Name         string `json:"name"`
			ExternalMTLS bool   `json:"external_mtls"`
		}{name, enabled})
	}
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	_, _ = fmt.Fprintf(c.Stdout, "External mTLS %s for identity %q.\n", state, name)
	return exitOK
}

type externalMTLSStatusJSON struct {
	Revision        string                   `json:"revision"`
	Error           string                   `json:"error,omitempty"`
	LastReloadError string                   `json:"last_reload_error,omitempty"`
	Anchors         []externalMTLSAnchorJSON `json:"anchors"`
}

type externalMTLSAnchorJSON struct {
	Name     string                    `json:"name"`
	Error    string                    `json:"error,omitempty"`
	Mappings []externalMTLSMappingJSON `json:"mappings"`
}

type externalMTLSMappingJSON struct {
	URI         string  `json:"uri"`
	Identity    string  `json:"identity"`
	LastSuccess *string `json:"last_success"`
	LastSerial  string  `json:"last_serial,omitempty"`
}

func (c *CLI) cmdExternalMTLSStatus(args []string) int {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		c.adminUsage()
		return exitOK
	}
	if len(args) == 0 || args[0] != "status" {
		return c.failUsage("admin external-mtls supports only: external-mtls status")
	}
	fs := c.newFlags("external-mtls status")
	cf := addConnFlags(c, fs)
	c.setUsage(fs, "admin external-mtls status [flags]",
		"Show active external mTLS trust, automatic reload errors and the last successful authentication for each mapping.", false)
	if !c.parseFlags(fs, args[1:]) || !c.rejectPositionals() {
		return exitUsage
	}
	conn, err := c.dialConn(cf)
	if err != nil {
		return c.failErr("", err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := callContext()
	defer cancel()
	resp, err := kmsv1.NewAdminServiceClient(conn).GetExternalMTLSStatus(cf.authCtx(ctx), &kmsv1.GetExternalMTLSStatusRequest{})
	if err != nil {
		return c.failErr("external-mtls status", err)
	}

	doc := externalMTLSStatusJSON{
		Revision: resp.GetRevision(), Error: resp.GetError(), LastReloadError: resp.GetLastReloadError(),
	}
	for _, anchor := range resp.GetAnchors() {
		a := externalMTLSAnchorJSON{Name: anchor.GetName(), Error: anchor.GetError()}
		for _, m := range anchor.GetMappings() {
			a.Mappings = append(a.Mappings, externalMTLSMappingJSON{
				URI: m.GetUri(), Identity: m.GetIdentity(),
				LastSuccess: jsonTime(m.GetLastSuccessUnixMs()), LastSerial: m.GetLastSerial(),
			})
		}
		doc.Anchors = append(doc.Anchors, a)
	}
	if c.jsonOutput() {
		return c.printJSON(doc)
	}
	if doc.Revision != "" {
		_, _ = fmt.Fprintf(c.Stdout, "Revision: %s\n", doc.Revision)
	}
	if doc.LastReloadError != "" {
		_, _ = fmt.Fprintf(c.Stdout, "Automatic reload rejected (%q). Active trust is unchanged.\n", doc.LastReloadError)
	}
	if doc.Error != "" {
		_, _ = fmt.Fprintf(c.Stdout, "External mTLS configuration error: %q\n", doc.Error)
	} else if len(doc.Anchors) == 0 {
		_, _ = fmt.Fprintln(c.Stdout, "No external CAs configured.")
	}
	var rows [][]string
	for _, a := range doc.Anchors {
		if a.Error != "" {
			_, _ = fmt.Fprintf(c.Stdout, "Anchor %q disabled: %q\n", a.Name, a.Error)
			continue
		}
		if len(a.Mappings) == 0 {
			rows = append(rows, []string{a.Name, "-", "-", "-", "-"})
		}
		for _, m := range a.Mappings {
			last, serial := "-", "-"
			if m.LastSuccess != nil {
				last, serial = *m.LastSuccess, m.LastSerial
			}
			rows = append(rows, []string{a.Name, m.URI, m.Identity, last, serial})
		}
	}
	if len(rows) > 0 {
		c.printTable([]string{"ANCHOR", "URI", "IDENTITY", "LAST SUCCESS (UTC)", "SERIAL"}, rows)
	}
	return exitOK
}
