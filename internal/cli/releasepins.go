package cli

import (
	"fmt"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c *CLI) cmdReleasePin(args []string, unpin bool) int {
	name := "pin"
	if unpin {
		name = "unpin"
	}
	fs := c.newFlags("release " + name)
	cf := addConnFlags(c, fs)
	var schema, expected optionalUint64
	fs.Var(&schema, "schema-version", "required schema track")
	fs.Var(&expected, "expected-pin-revision", "required pin revision from subscribers (0 for never pinned)")
	identity := fs.String("identity", "", "subscriber identity")
	client := fs.String("client", "", "subscriber client name")
	instance := fs.String("instance", "", "subscriber instance ID")
	session := fs.String("session", "", "exact client process session ID")
	c.setUsage(fs, "release "+name+" ENV/APP NAME [VERSION] [flags]", "Assign an exact release to one client process; unpin follows the active track.", false)
	if !c.parseFlags(fs, args) {
		return 2
	}
	pos := c.args()
	want := 3
	if unpin {
		want = 2
	}
	if len(pos) != want || !schema.set || !expected.set || *identity == "" || *client == "" || *instance == "" || *session == "" {
		return c.failUsage("%s requires ENV/APP NAME, schema-version, expected-pin-revision, identity, client, instance and session", name)
	}
	ns, err := parseNamespaceProto(pos[0])
	if err != nil {
		return c.failUsage("invalid namespace: %v", err)
	}
	var version uint64
	if !unpin {
		version, err = parseVersion(pos[2])
		if err != nil || version == 0 {
			return c.failUsage("invalid release version")
		}
	}
	conn, err := c.dialConn(cf)
	if err != nil {
		return c.failErr("", err)
	}
	defer func() { _ = conn.Close() }()
	rpc := kmsv1.NewConfigurationReleaseServiceClient(conn)
	if version > 0 {
		validateCtx, cancelValidate := callContext()
		validation, err := rpc.ValidateRelease(cf.authCtx(validateCtx), &kmsv1.ValidateReleaseRequest{Namespace: ns, Name: pos[1], Version: version, SchemaVersion: &schema.value})
		cancelValidate()
		if err != nil {
			return c.failErr("validate pin", err)
		}
		if !validation.Valid {
			return c.failErr("validate pin", status.Error(codes.FailedPrecondition, "selected release is invalid"))
		}
	}
	target := fmt.Sprintf("to version %d", version)
	if unpin {
		target = "to follow the active release"
	}
	action := fmt.Sprintf("%s instance %s/%s session %s %s for %s schema %d in", name, *client, *instance, *session, target, pos[1], schema.value)
	if ok, code := c.confirmDestructive(action, namespaceDisplay(ns)); !ok {
		return code
	}
	ctx, cancel := callContext()
	defer cancel()
	out, err := rpc.SetReleasePin(cf.authCtx(ctx), &kmsv1.SetReleasePinRequest{Session: &kmsv1.ReleaseSessionRef{Namespace: ns, Name: pos[1], SchemaVersion: &schema.value, Identity: *identity, ClientName: *client, InstanceId: *instance, SessionId: *session}, Version: version, ExpectedPinRevision: &expected.value})
	if err != nil {
		return c.failErr("release "+name, err)
	}
	if c.jsonOutput() {
		return c.printJSON(releasePinJSON{ActivationRevision: out.GetActivationRevision(), PinRevision: out.GetPinRevision(), Pinned: out.GetPinned(), SchemaVersion: schema.value, SessionID: *session, TargetRevision: out.GetTargetRevision(), TargetVersion: out.GetRelease().GetVersion()})
	}
	c.info("Assigned schema %d release %d to process %s; application acknowledgement is pending", schema.value, out.GetRelease().GetVersion(), *session)
	return 0
}

// releasePinJSON is the --json result of release pin/unpin. Fields are in
// alphabetical order to match the key order of the previous map encoding.
type releasePinJSON struct {
	ActivationRevision uint64 `json:"activation_revision"`
	PinRevision        uint64 `json:"pin_revision"`
	Pinned             bool   `json:"pinned"`
	SchemaVersion      uint64 `json:"schema_version"`
	SessionID          string `json:"session_id"`
	TargetRevision     uint64 `json:"target_revision"`
	TargetVersion      uint64 `json:"target_version"`
}
