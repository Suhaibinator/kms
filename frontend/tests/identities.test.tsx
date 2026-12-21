import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "@/lib/api";
import type { Identity, IdentityCert, Namespace } from "@/lib/types";
import { createStoredZip } from "@/lib/zip";
import IdentitiesPage from "@/pages/identities";
import { chooseSelectOption } from "./select-test-utils";

const mocks = vi.hoisted(() => ({
  query: {} as Record<string, string>,
  replace: vi.fn(async () => true),
  namespaces: [] as Namespace[],
  namespacesLoading: false,
  namespacesError: null as unknown,
  reloadNamespaces: vi.fn(),
  toast: {
    error: vi.fn(),
    success: vi.fn(),
  },
}));

vi.mock("next/router", () => ({
  useRouter: () => ({
    pathname: "/identities",
    query: mocks.query,
    isReady: true,
    replace: mocks.replace,
    events: { on: vi.fn(), off: vi.fn() },
  }),
}));
vi.mock("@/context/ToastContext", () => ({ useToast: () => mocks.toast }));
// The page asks who is signed in before it offers bulk revoke.
vi.mock("@/context/AuthContext", () => ({
  useAuth: () => ({ identity: { name: "root", kind: "admin", namespace: null } }),
}));
vi.mock("@/lib/hooks", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/hooks")>();
  return {
    ...actual,
    useNamespaces: () => ({
      namespaces: mocks.namespaces,
      loading: mocks.namespacesLoading,
      error: mocks.namespacesError,
      reload: mocks.reloadNamespaces,
    }),
  };
});

function namespace(methods: Namespace["allowed_auth_methods"], app = "billing"): Namespace {
  return {
    env: "prod",
    app,
    description: "Billing service",
    allowed_auth_methods: methods,
    created_by: "admin",
    created_at_unix_ms: 1,
    parameter_count: 0,
    secret_count: 0,
  };
}

async function openWizard() {
  render(<IdentitiesPage />);
  await screen.findByText("No identities yet");
  fireEvent.click(screen.getAllByRole("button", { name: "Connect application" })[0]);
  return screen.getByRole("dialog", { name: "Connect application — choose application" });
}

/** Ticks the "stored securely" acknowledgement that gates Continue, then continues. */
function acknowledgeAndContinue(saveDialog: HTMLElement) {
  const proceed = within(saveDialog).getByRole("button", {
    name: /I've saved (it|them) — continue/,
  });
  expect(proceed).toBeDisabled();
  fireEvent.click(
    within(saveDialog).getByRole("checkbox", { name: /I have stored this credential securely/ }),
  );
  expect(proceed).toBeEnabled();
  fireEvent.click(proceed);
}

async function selectApplication(dialog: HTMLElement) {
  await chooseSelectOption(
    within(dialog).getByRole("combobox", { name: "Application" }),
    "billing",
  );
  await chooseSelectOption(within(dialog).getByRole("combobox", { name: "Environment" }), "prod");
}

function centralDirectoryModes(buffer: ArrayBuffer): Map<string, { host: number; mode: number }> {
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  const modes = new Map<string, { host: number; mode: number }>();
  for (let offset = 0; offset <= bytes.byteLength - 46; offset += 1) {
    if (view.getUint32(offset, true) !== 0x02014b50) continue;
    const versionMadeBy = view.getUint16(offset + 4, true);
    const nameLength = view.getUint16(offset + 28, true);
    const name = new TextDecoder().decode(bytes.slice(offset + 46, offset + 46 + nameLength));
    const externalAttributes = view.getUint32(offset + 38, true);
    modes.set(name, { host: versionMadeBy >>> 8, mode: externalAttributes >>> 16 });
  }
  return modes;
}

beforeEach(() => {
  mocks.query = {};
  mocks.replace.mockClear();
  mocks.namespaces = [];
  mocks.namespacesLoading = false;
  mocks.namespacesError = null;
  mocks.reloadNamespaces.mockReset();
  mocks.toast.error.mockReset();
  mocks.toast.success.mockReset();
  vi.spyOn(api, "listIdentities").mockResolvedValue({ identities: [], next_page_token: "" });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("identity onboarding", () => {
  it("restores the previous credential choices when External CA is unchecked", async () => {
    mocks.namespaces = [namespace(["mtls", "token"])];
    vi.spyOn(api, "externalMTLS").mockResolvedValue({ revision: "", anchors: [] });
    const dialog = await openWizard();
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    await selectApplication(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    const mtls = screen.getByRole("checkbox", { name: /mTLS client certificate/ });
    const token = screen.getByRole("checkbox", { name: /Bearer token/ });
    const external = screen.getByRole("checkbox", { name: /External CA/ });
    for (const withToken of [false, true]) {
      if (withToken) fireEvent.click(token);
      fireEvent.click(external);
      await screen.findByText("Pending mapping");
      expect(mtls).not.toBeChecked();
      expect(token).not.toBeChecked();
      fireEvent.click(external);
      expect(mtls).toBeChecked();
      expect(token).toHaveAttribute("aria-checked", String(withToken));
      expect(screen.getByRole("button", { name: "Create application credentials" })).toBeEnabled();
    }
  });

  it("registers an external client, checks its exact mapping and verifies from the workload", async () => {
    mocks.namespaces = [namespace(["mtls", "token"])];
    const status = vi.spyOn(api, "externalMTLS").mockResolvedValue({
      revision: "rev1",
      anchors: [{ name: "cluster-prod", mappings: [] }],
    });
    const register = vi
      .spyOn(api, "createIdentity")
      .mockResolvedValue({ identity: identity("billing-api", { external_mtls: true }) });
    const dialog = await openWizard();
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    await selectApplication(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    fireEvent.click(screen.getByRole("checkbox", { name: /Bearer token/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /External CA/ }));
    await screen.findByText("Pending mapping");
    expect(screen.getByRole("checkbox", { name: /mTLS client certificate/ })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: /Bearer token/ })).not.toBeChecked();
    expect(screen.queryByLabelText("Certificate lifetime (days)")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Register client" }));
    const setup = within(
      await screen.findByRole("dialog", { name: "External mTLS — billing-api" }),
    );
    expect(register).toHaveBeenCalledWith({
      name: "billing-api",
      kind: "client",
      namespace: { env: "prod", app: "billing" },
      auth_methods: ["external-mtls"],
      cert_ttl_seconds: 0,
    });
    expect(screen.queryByText("Save credentials")).toBeNull();
    expect(setup.queryByRole("button", { name: /download/i })).toBeNull();
    expect(setup.getByText(/External mTLS enabled/)).toBeVisible();
    expect(setup.getByText("security.external_mtls_watch")).toBeVisible();
    expect(setup.getByText("SIGHUP")).toBeVisible();
    expect(mocks.toast.success).not.toHaveBeenCalled();
    const field = setup.getByRole("textbox", { name: "Certificate URI" });
    fireEvent.change(field, { target: { value: "spiffe://example.org/ns/../sa/api" } });
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(setup.queryByRole("button", { name: "Copy mapping" })).toBeNull();
    const uri = "spiffe://example.org/ns/billing/sa/api";
    fireEvent.change(field, { target: { value: uri } });
    expect(setup.getByText(/# Add under mappings for cluster-prod/)).toHaveTextContent(
      `- uri: "${uri}" identity: "billing-api"`,
    );
    expect(setup.getByRole("button", { name: "Copy mapping" })).toBeEnabled();
    fireEvent.click(setup.getByRole("button", { name: "Verify connection" }));
    expect(setup.getByText(/parameter-store whoami/)).toHaveTextContent(
      "-u KMS_TOKEN -u KMS_TOKEN_FILE",
    );
    expect(setup.getByText(/Enable automatic certificate reload/)).toBeVisible();
    status.mockResolvedValue({
      revision: "rev2",
      anchors: [
        {
          name: "cluster-prod",
          mappings: [
            {
              uri,
              identity: "billing-api",
              last_serial: "ac15",
              last_success_unix_ms: 1_770_000_000_000,
            },
          ],
        },
      ],
    });
    fireEvent.click(setup.getByRole("button", { name: "Refresh mappings" }));
    expect(await setup.findByText("Configured")).toBeVisible();
    expect(setup.getByText("ac15")).toBeVisible();
    fireEvent.click(setup.getByRole("button", { name: "Back" }));
    expect(setup.getByRole("textbox", { name: "Certificate URI" })).toHaveValue(uri);
    expect(setup.getByText(/already maps to this client/)).toBeVisible();
    expect(setup.queryByRole("button", { name: "Copy mapping" })).toBeNull();
  });

  it("requires reviewing mappings before enabling and permits revocation during an outage", async () => {
    mocks.namespaces = [namespace(["mtls"])];
    const disabled = identity("billing-api");
    const enabled = { ...disabled, external_mtls: true };
    vi.mocked(api.listIdentities)
      .mockResolvedValueOnce({ identities: [disabled], next_page_token: "" })
      .mockResolvedValue({ identities: [enabled], next_page_token: "" });
    const status = vi.spyOn(api, "externalMTLS").mockRejectedValue(new Error("unavailable"));
    const toggle = vi.spyOn(api, "setIdentityExternalMTLS").mockResolvedValue({});
    render(<IdentitiesPage />);
    async function manage() {
      fireEvent.click(await screen.findByRole("button", { name: "More actions for billing-api" }));
      fireEvent.click(await screen.findByRole("menuitem", { name: "External mTLS" }));
      return within(await screen.findByRole("dialog", { name: "External mTLS — billing-api" }));
    }
    const review = await manage();
    await review.findByText(/Could not check external mappings/);
    const enable = review.getByRole("button", { name: "Enable external mTLS" });
    expect(enable).toBeDisabled();
    const uri = "spiffe://example.org/ns/billing/sa/api";
    status.mockResolvedValueOnce({
      revision: "rev1",
      anchors: [{ name: "cluster-prod", mappings: [{ uri, identity: "billing-api" }] }],
    });
    fireEvent.click(review.getByRole("button", { name: "Refresh mappings" }));
    await review.findByText(uri);
    fireEvent.click(enable);
    await waitFor(() => expect(toggle).toHaveBeenCalledWith("billing-api", true));
    await review.findByRole("button", { name: "Verify connection" });
    fireEvent.click(review.getAllByRole("button", { name: "Close" })[0]);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const current = await manage();
    await current.findByText(/Could not check external mappings/);
    fireEvent.click(current.getByRole("button", { name: "Disable external mTLS" }));
    const confirm = within(await screen.findByRole("dialog", { name: "Disable external mTLS?" }));
    expect(toggle).toHaveBeenCalledTimes(1);
    fireEvent.click(confirm.getByRole("button", { name: "Disable external mTLS" }));
    await waitFor(() => expect(toggle).toHaveBeenCalledWith("billing-api", false));
  });

  it("allows dotted identity filenames while rejecting path-like ZIP entries", () => {
    expect(() =>
      createStoredZip([
        { name: "service..blue..crt", content: "certificate", mode: 0o644 },
        { name: "service..blue..key", content: "key", mode: 0o600 },
      ]),
    ).not.toThrow();
    expect(() => createStoredZip([{ name: "..", content: "unsafe" }])).toThrow(/simple filenames/);
    expect(() => createStoredZip([{ name: "dir/key", content: "unsafe" }])).toThrow(
      /simple filenames/,
    );
  });

  it("reports a malformed name and a missing namespace inline before advancing", async () => {
    mocks.namespaces = [namespace(["mtls"])];
    const createIdentity = vi.spyOn(api, "createIdentity");
    const dialog = await openWizard();
    const nameInput = within(dialog).getByRole("textbox", {
      name: "Application identity name",
    });

    // A pristine form is never pre-shouted at.
    expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument();

    fireEvent.change(nameInput, { target: { value: "bad name!" } });
    fireEvent.blur(nameInput);
    expect(within(dialog).getByText(/Name must start with a letter or digit/)).toBeVisible();
    expect(nameInput).toHaveAttribute("aria-invalid", "true");

    const advance = within(dialog).getByRole("button", { name: "Continue to authentication" });
    fireEvent.click(advance);
    expect(
      screen.queryByRole("dialog", { name: "Connect application — authentication" }),
    ).not.toBeInTheDocument();

    // With the name fixed, the unselected namespace is the remaining blocker.
    fireEvent.change(nameInput, { target: { value: "billing-api" } });
    expect(
      within(dialog).queryByText(/Name must start with a letter or digit/),
    ).not.toBeInTheDocument();
    fireEvent.click(advance);
    expect(
      within(dialog).getByText("Choose the namespace this application will use."),
    ).toBeVisible();
    expect(
      screen.queryByRole("dialog", { name: "Connect application — authentication" }),
    ).not.toBeInTheDocument();

    await selectApplication(dialog);
    expect(
      within(dialog).queryByText("Choose the namespace this application will use."),
    ).not.toBeInTheDocument();
    fireEvent.click(advance);
    expect(
      screen.getByRole("dialog", { name: "Connect application — authentication" }),
    ).toBeVisible();
    expect(createIdentity).not.toHaveBeenCalled();
  });

  it("keeps CA export and privileged identity types in clearly labelled advanced areas", async () => {
    vi.spyOn(api, "createIdentity").mockResolvedValue({
      identity: {
        name: "deploy-admin",
        kind: "admin",
        namespace: null,
        has_token: true,
        certs: [],
      },
      token: "kms_admin_once",
    });
    render(<IdentitiesPage />);
    await screen.findByText("No identities yet");
    expect(screen.queryByRole("button", { name: "Download CA cert" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByText("Advanced identity and CA tools"));
    expect(screen.getByRole("button", { name: "Export client-issuing CA" })).toBeVisible();
    expect(screen.getByText(/applications must not use it to trust the KMS server/i)).toBeVisible();

    fireEvent.click(screen.getAllByRole("button", { name: "Connect application" })[0]);
    const dialog = screen.getByRole("dialog", {
      name: "Connect application — choose application",
    });

    fireEvent.click(within(dialog).getByText("Advanced identity type"));
    const identityType = within(dialog).getByRole("combobox", { name: "Identity type" });
    await chooseSelectOption(identityType, "Administrator");
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "deploy-admin" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));

    const authDialog = screen.getByRole("dialog", {
      name: "New identity — authentication",
    });
    expect(within(authDialog).queryByRole("checkbox", { name: /External CA/ })).toBeNull();
    expect(within(authDialog).getByRole("checkbox", { name: /Bearer token/ })).toBeChecked();
    expect(within(authDialog).getByRole("checkbox", { name: /Bearer token/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );

    fireEvent.click(
      within(authDialog).getByRole("button", { name: "Create identity credentials" }),
    );
    const saveDialog = await screen.findByRole("dialog", { name: "Save these credentials now" });
    acknowledgeAndContinue(saveDialog);
    const adminDialog = screen.getByRole("dialog", { name: "Use the administrator identity" });
    expect(
      within(adminDialog).getByText(/No policy is required for an administrator/),
    ).toBeVisible();
    expect(
      within(adminDialog).queryByRole("link", { name: "Open policies" }),
    ).not.toBeInTheDocument();
  });

  it("offers administrators a token only, because admin certificates are issued offline", async () => {
    // The API rejects `mtls` for an admin kind outright: certificates for an
    // administrator come from `parameter-store admin-cert issue` on the host.
    const createIdentity = vi.spyOn(api, "createIdentity").mockResolvedValue({
      identity: {
        name: "deploy-admin",
        kind: "admin",
        namespace: null,
        has_token: true,
        certs: [],
      },
      token: "kms_admin_once",
    });
    render(<IdentitiesPage />);
    await screen.findByText("No identities yet");
    fireEvent.click(screen.getAllByRole("button", { name: "Connect application" })[0]);
    const dialog = screen.getByRole("dialog", {
      name: "Connect application — choose application",
    });

    fireEvent.click(within(dialog).getByText("Advanced identity type"));
    await chooseSelectOption(
      within(dialog).getByRole("combobox", { name: "Identity type" }),
      "Administrator",
    );
    expect(
      within(dialog).getByText(/this identity cannot sign in until an operator issues one offline/),
    ).toBeVisible();
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "deploy-admin" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));

    const authDialog = screen.getByRole("dialog", { name: "New identity — authentication" });
    const mtls = within(authDialog).getByRole("checkbox", { name: /mTLS client certificate/ });
    expect(mtls).not.toBeChecked();
    expect(mtls).toHaveAttribute("aria-disabled", "true");
    expect(within(authDialog).getByText(/issued offline with/)).toBeVisible();
    expect(within(authDialog).getByText("parameter-store admin-cert issue")).toBeVisible();

    // Even if the disabled control is reached anyway, the payload cannot grow
    // a method the server refuses.
    fireEvent.click(mtls);
    expect(mtls).not.toBeChecked();
    expect(
      within(authDialog).queryByLabelText("Certificate lifetime (days)"),
    ).not.toBeInTheDocument();

    fireEvent.click(
      within(authDialog).getByRole("button", { name: "Create identity credentials" }),
    );
    await waitFor(() =>
      expect(createIdentity).toHaveBeenCalledWith({
        name: "deploy-admin",
        kind: "admin",
        namespace: null,
        auth_methods: ["token"],
        cert_ttl_seconds: 0,
      }),
    );
  });

  it("explains that admin certificates are issued offline in the certificates modal", async () => {
    const admin = identity("root-admin", {
      kind: "admin",
      namespace: null,
      has_token: true,
      certs: [cert("abcd")],
    });
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [admin],
      next_page_token: "",
    });
    const issueCert = vi.spyOn(api, "issueCert");
    render(<IdentitiesPage />);
    const row = (await screen.findByText("root-admin")).closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Certificates" }));

    const certsDialog = screen.getByRole("dialog", { name: "Certificates — root-admin" });
    expect(within(certsDialog).getByText(/Admin certificates are issued offline/)).toBeVisible();
    expect(
      within(certsDialog).getByText("parameter-store admin-cert issue NAME --out DIR"),
    ).toBeVisible();
    // No online issuance for an admin — the form is gone, not merely disabled.
    expect(
      within(certsDialog).queryByRole("button", { name: "Issue new certificate" }),
    ).not.toBeInTheDocument();
    expect(
      within(certsDialog).queryByLabelText("New cert lifetime (days)"),
    ).not.toBeInTheDocument();
    expect(issueCert).not.toHaveBeenCalled();

    // Revocation stays online: a stolen admin cert must be killable from here.
    expect(within(certsDialog).getByText("fp-abcd")).toBeVisible();
    expect(within(certsDialog).getByRole("button", { name: "Revoke" })).toBeEnabled();
  });

  it("shows namespace failures with a retry instead of claiming no namespaces exist", async () => {
    mocks.namespacesError = new Error("offline");
    const dialog = await openWizard();

    expect(within(dialog).getByText("Could not load application namespaces.")).toBeVisible();
    expect(
      within(dialog).queryByText(/No application namespaces are available/),
    ).not.toBeInTheDocument();
    const retry = within(dialog).getByRole("button", { name: "Retry namespace list" });
    fireEvent.click(retry);
    expect(mocks.reloadNamespaces).toHaveBeenCalledOnce();
    expect(
      within(dialog).getByRole("button", { name: "Continue to authentication" }),
    ).toBeDisabled();
  });

  it("disables credential operations rejected by an identity's bound namespace", async () => {
    mocks.namespaces = [namespace(["token"], "token-home"), namespace(["mtls"], "mtls-home")];
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [
        {
          name: "cert-blocked",
          kind: "client",
          namespace: { env: "prod", app: "token-home" },
          has_token: true,
          certs: [],
        },
        {
          name: "token-blocked",
          kind: "client",
          namespace: { env: "prod", app: "mtls-home" },
          has_token: true,
          certs: [],
        },
      ],
      next_page_token: "",
    });
    const issueCert = vi.spyOn(api, "issueCert");
    const rotateIdentity = vi.spyOn(api, "rotateIdentity");

    render(<IdentitiesPage />);
    const certRow = (await screen.findByText("cert-blocked")).closest("tr");
    expect(certRow).not.toBeNull();
    fireEvent.click(within(certRow as HTMLElement).getByRole("button", { name: "Certificates" }));

    const certificateDialog = screen.getByRole("dialog", {
      name: "Certificates — cert-blocked",
    });
    expect(
      within(certificateDialog).getByText(/New certificate issuance is disabled/),
    ).toBeVisible();
    expect(
      within(certificateDialog).getByText(/bound namespace does not accept mTLS/),
    ).toBeVisible();
    expect(
      within(certificateDialog).getByRole("button", { name: "Issue new certificate" }),
    ).toBeDisabled();
    expect(issueCert).not.toHaveBeenCalled();

    fireEvent.click(within(certificateDialog).getByRole("button", { name: "Close" }));
    const tokenRow = screen.getByText("token-blocked").closest("tr");
    expect(tokenRow).not.toBeNull();
    // Rotation lives behind the row's kebab, with the reason on the item.
    fireEvent.click(
      within(tokenRow as HTMLElement).getByRole("button", {
        name: "More actions for token-blocked",
      }),
    );
    const rotate = await screen.findByRole("menuitem", { name: /Rotate token/ });
    expect(rotate).toHaveAttribute("aria-disabled", "true");
    expect(rotate).toHaveTextContent(/Rotation unavailable.*does not accept token/);
    expect(rotateIdentity).not.toHaveBeenCalled();
  });

  it("requires an explicit target namespace for unbound client integrations", async () => {
    vi.spyOn(api, "createIdentity").mockResolvedValue({
      identity: {
        name: "release-tool",
        kind: "client",
        namespace: null,
        has_token: true,
        certs: [],
      },
      token: "kms_tool_once",
    });
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByText("Advanced identity type"));
    await chooseSelectOption(
      within(dialog).getByRole("combobox", { name: "Identity type" }),
      "Unbound client / tooling",
    );
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "release-tool" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));

    const authDialog = screen.getByRole("dialog", {
      name: "New identity — authentication",
    });
    fireEvent.click(within(authDialog).getByRole("checkbox", { name: /mTLS client certificate/ }));
    fireEvent.click(within(authDialog).getByRole("checkbox", { name: /Bearer token/ }));
    fireEvent.click(
      within(authDialog).getByRole("button", { name: "Create identity credentials" }),
    );

    const saveDialog = await screen.findByRole("dialog", { name: "Save these credentials now" });
    acknowledgeAndContinue(saveDialog);
    const integrationDialog = screen.getByRole("dialog", { name: "Integrate the application" });
    expect(
      within(integrationDialog).getByText(/An unbound client has no default namespace/),
    ).toBeVisible();
    expect(within(integrationDialog).getByText(/absolute keys such as/)).toHaveTextContent(
      "/prod/app/key",
    );
    expect(within(integrationDialog).getByText(/Namespace: "prod\/app"/)).toBeVisible();
    expect(
      within(integrationDialog).getByText(/policy grants authorization but does not tell an SDK/),
    ).toBeVisible();
  });

  it("requires every selected method to be accepted and integrates a token-only app", async () => {
    mocks.namespaces = [namespace(["token"])];
    const createIdentity = vi.spyOn(api, "createIdentity").mockResolvedValue({
      identity: {
        name: "billing-api",
        kind: "client",
        namespace: { env: "prod", app: "billing" },
        has_token: true,
        certs: [],
      },
      token: "kms_token_once",
    });
    const dialog = await openWizard();
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    await selectApplication(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));

    const authDialog = screen.getByRole("dialog", {
      name: "Connect application — authentication",
    });
    expect(
      within(authDialog).getByText(/Every selected method must be accepted by this namespace/),
    ).toBeVisible();
    const create = within(authDialog).getByRole("button", {
      name: "Create application credentials",
    });
    expect(create).toBeDisabled();

    fireEvent.click(within(authDialog).getByRole("checkbox", { name: /Bearer token/ }));
    expect(create).toBeDisabled();
    expect(within(authDialog).getByText(/Deselect mtls/)).toBeVisible();

    fireEvent.click(within(authDialog).getByRole("checkbox", { name: /mTLS client certificate/ }));
    expect(create).toBeEnabled();
    fireEvent.click(create);

    const saveDialog = await screen.findByRole("dialog", { name: "Save these credentials now" });
    expect(within(saveDialog).queryByText(/client certificate \(PEM\)/i)).not.toBeInTheDocument();
    acknowledgeAndContinue(saveDialog);

    const integrationDialog = screen.getByRole("dialog", { name: "Integrate the application" });
    expect(within(integrationDialog).getByText("Token and server trust")).toBeVisible();
    expect(within(integrationDialog).getByText(/TLSFromFiles\("server-ca\.crt"\)/)).toBeVisible();
    expect(within(integrationDialog).getByText(/os\.Getenv\("KMS_TOKEN"\)/)).toBeVisible();

    const goTab = within(integrationDialog).getByRole("tab", { name: "Go" });
    const pythonTab = within(integrationDialog).getByRole("tab", { name: "Python" });
    const typescriptTab = within(integrationDialog).getByRole("tab", { name: "TypeScript" });
    expect(goTab).toHaveAttribute("tabindex", "0");
    expect(pythonTab).toHaveAttribute("tabindex", "-1");

    goTab.focus();
    fireEvent.keyDown(goTab, { key: "ArrowRight" });
    // happy-dom does not perform the browser's focus move after Base UI updates
    // its roving tabindex, so verify the keyboard destination and activate it.
    expect(pythonTab).toHaveAttribute("tabindex", "0");
    fireEvent.click(pythonTab);
    expect(pythonTab).toHaveAttribute("aria-selected", "true");
    expect(within(integrationDialog).getByText(/tls_from_files\("server-ca\.crt"\)/)).toBeVisible();
    expect(within(integrationDialog).getByText(/with Client\(/)).toBeVisible();
    expect(within(integrationDialog).getByText(/Application work goes here/)).toBeVisible();

    fireEvent.keyDown(pythonTab, { key: "End" });
    expect(typescriptTab).toHaveAttribute("tabindex", "0");
    fireEvent.click(typescriptTab);
    expect(within(integrationDialog).getByText(/tlsFromFiles\("server-ca\.crt"\)/)).toBeVisible();
    expect(within(integrationDialog).getByText(/try \{/)).toBeVisible();
    expect(within(integrationDialog).getByText(/finally \{/)).toBeVisible();
    fireEvent.keyDown(typescriptTab, { key: "Home" });
    expect(goTab).toHaveAttribute("tabindex", "0");

    expect(createIdentity).toHaveBeenCalledWith({
      name: "billing-api",
      kind: "client",
      namespace: { env: "prod", app: "billing" },
      auth_methods: ["token"],
      cert_ttl_seconds: 0,
    });
  });

  it("continues through one-time downloads, SDK snippets, server trust, and policies", async () => {
    mocks.namespaces = [namespace(["mtls"])];
    const objectUrl = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:kms-credentials");
    const downloadedNames: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloadedNames.push(this.download);
    });
    const createIdentity = vi.spyOn(api, "createIdentity").mockResolvedValue({
      identity: {
        name: "billing-api",
        kind: "client",
        namespace: { env: "prod", app: "billing" },
        has_token: false,
        certs: [],
      },
      cert: {
        cert_pem: "-----BEGIN CERTIFICATE-----\nclient\n-----END CERTIFICATE-----",
        key_pem: "-----BEGIN PRIVATE KEY-----\nprivate\n-----END PRIVATE KEY-----",
        serial: "1234",
        not_after_unix_ms: 4_102_444_800_000,
      },
    });
    const dialog = await openWizard();
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    await selectApplication(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    fireEvent.click(
      screen.getByRole("button", {
        name: "Create application credentials",
      }),
    );

    const saveDialog = await screen.findByRole("dialog", { name: "Save these credentials now" });
    const progress = within(saveDialog).getByRole("list", {
      name: "Connect application progress",
    });
    expect(within(progress).getAllByRole("listitem")).toHaveLength(4);
    expect(within(progress).getByText("Save credentials").closest("li")).toHaveAttribute(
      "aria-current",
      "step",
    );
    const downloadBoth = within(saveDialog).getByRole("button", {
      name: "Download both (.zip)",
    });
    expect(downloadBoth).toBeVisible();
    expect(
      within(saveDialog).getByText(/Download and deploy the application credential pair/),
    ).toBeVisible();
    fireEvent.click(downloadBoth);
    expect(objectUrl).toHaveBeenCalledOnce();
    expect(downloadedNames).toEqual(["billing-api-mtls-credentials.zip"]);
    const archive = objectUrl.mock.calls[0][0] as Blob;
    expect(archive).toBeInstanceOf(Blob);
    expect(archive.type).toBe("application/zip");
    const archiveBuffer = await archive.arrayBuffer();
    const archiveText = new TextDecoder().decode(archiveBuffer);
    expect(archiveText).toContain("billing-api.crt");
    expect(archiveText).toContain("billing-api.key");
    expect(centralDirectoryModes(archiveBuffer)).toEqual(
      new Map([
        ["billing-api.crt", { host: 3, mode: 0o100644 }],
        ["billing-api.key", { host: 3, mode: 0o100600 }],
      ]),
    );
    expect(within(saveDialog).getByText(/ZIP itself contains the private key/)).toBeVisible();
    expect(within(saveDialog).getByText(/delete the ZIP after secure deployment/)).toBeVisible();

    expect(createIdentity).toHaveBeenCalledWith({
      name: "billing-api",
      kind: "client",
      namespace: { env: "prod", app: "billing" },
      auth_methods: ["mtls"],
      cert_ttl_seconds: 90 * 86_400,
    });

    acknowledgeAndContinue(saveDialog);
    const integrationDialog = screen.getByRole("dialog", { name: "Integrate the application" });
    expect(within(integrationDialog).getByText("Integrate").closest("li")).toHaveAttribute(
      "aria-current",
      "step",
    );
    expect(within(integrationDialog).getByText(/You still need the KMS server CA/)).toBeVisible();
    expect(within(integrationDialog).getByText(/MTLSFromFiles/)).toBeVisible();

    fireEvent.click(within(integrationDialog).getByRole("tab", { name: "Python" }));
    expect(within(integrationDialog).getByText(/from kms_paramstore import/)).toBeVisible();
    fireEvent.click(within(integrationDialog).getByRole("tab", { name: "TypeScript" }));
    expect(within(integrationDialog).getByText(/mtlsFromFiles/)).toBeVisible();

    expect(within(integrationDialog).getByText(/writes need a policy/i)).toBeVisible();
    expect(within(integrationDialog).getByRole("link", { name: "Open policies" })).toHaveAttribute(
      "href",
      "/policies",
    );

    await waitFor(() => expect(mocks.toast.success).toHaveBeenCalled());
  });
});

function identity(name: string, overrides: Partial<Identity> = {}): Identity {
  return {
    name,
    kind: "client",
    namespace: { env: "prod", app: "billing" },
    has_token: false,
    certs: [],
    ...overrides,
  };
}

function cert(serial: string): IdentityCert {
  return {
    serial,
    fingerprint: `fp-${serial}`,
    not_after_unix_ms: 4_102_444_800_000,
    created_at_unix_ms: 1,
    revoked_at_unix_ms: 0,
  };
}

describe("identity wizard validation", () => {
  it("points at the applications page when no namespaces exist", async () => {
    const dialog = await openWizard();
    expect(within(dialog).getByRole("link", { name: "Create an application" })).toHaveAttribute(
      "href",
      "/applications",
    );
  });

  it("reports an empty name inline instead of toasting", async () => {
    mocks.namespaces = [namespace(["mtls"])];
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    expect(mocks.toast.error).not.toHaveBeenCalled();
    expect(within(dialog).getByText("Name is required.")).toBeVisible();
    expect(
      screen.queryByRole("dialog", { name: "Connect application — authentication" }),
    ).not.toBeInTheDocument();
  });

  it("uses a mode-aware title for advanced identity types", async () => {
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByText("Advanced identity type"));
    await chooseSelectOption(
      within(dialog).getByRole("combobox", { name: "Identity type" }),
      "Administrator",
    );
    expect(screen.getByRole("dialog", { name: "New identity — choose type" })).toBeVisible();
  });

  it("rejects an invalid certificate lifetime inline and disables Create", async () => {
    mocks.namespaces = [namespace(["mtls"])];
    const createIdentity = vi.spyOn(api, "createIdentity");
    const dialog = await openWizard();
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    await selectApplication(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));

    const authDialog = screen.getByRole("dialog", {
      name: "Connect application — authentication",
    });
    const days = within(authDialog).getByLabelText("Certificate lifetime (days)");
    expect(days).not.toHaveAttribute("required");
    const create = within(authDialog).getByRole("button", {
      name: "Create application credentials",
    });
    expect(create).toBeEnabled();

    fireEvent.change(days, { target: { value: "0" } });
    fireEvent.blur(days);
    expect(within(authDialog).getByRole("alert")).toHaveTextContent(
      "Certificate lifetime must be a whole number of days.",
    );
    expect(days).toHaveAttribute("aria-invalid", "true");
    expect(create).toBeDisabled();
    // The disabled button explains itself beside the footer.
    expect(within(authDialog).getByRole("status")).toHaveTextContent(
      "Certificate lifetime must be a whole number of days.",
    );

    fireEvent.change(days, { target: { value: "" } });
    expect(within(authDialog).getByRole("alert")).toHaveTextContent(
      "Enter a certificate lifetime in days.",
    );
    expect(within(authDialog).getByRole("status")).toHaveTextContent(
      "Enter a certificate lifetime in days.",
    );
    expect(create).toBeDisabled();

    fireEvent.change(days, { target: { value: "30" } });
    expect(within(authDialog).queryByRole("alert")).not.toBeInTheDocument();
    expect(create).toBeEnabled();
    expect(mocks.toast.error).not.toHaveBeenCalled();
    expect(createIdentity).not.toHaveBeenCalled();
  });

  it("explains a disabled Create when no credential method is selected", async () => {
    mocks.namespaces = [namespace(["mtls", "token"])];
    const dialog = await openWizard();
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    await selectApplication(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    const authDialog = screen.getByRole("dialog", {
      name: "Connect application — authentication",
    });
    fireEvent.click(within(authDialog).getByRole("checkbox", { name: /mTLS client certificate/ }));
    expect(within(authDialog).getByRole("alert")).toHaveTextContent(
      "Select at least one credential method.",
    );
    expect(within(authDialog).getByRole("status")).toHaveTextContent(
      "Select at least one credential method.",
    );
    expect(
      within(authDialog).getByRole("button", { name: "Create application credentials" }),
    ).toBeDisabled();
  });

  it("names a duplicate identity inline on the first step instead of toasting", async () => {
    mocks.namespaces = [namespace(["mtls"])];
    vi.spyOn(api, "createIdentity").mockRejectedValue(
      new ApiError("already_exists", "identity exists", 409),
    );
    const dialog = await openWizard();
    const nameInput = within(dialog).getByRole("textbox", { name: "Application identity name" });
    fireEvent.change(nameInput, { target: { value: "billing-api" } });
    await selectApplication(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    fireEvent.click(screen.getByRole("button", { name: "Create application credentials" }));

    const stepOne = await screen.findByRole("dialog", {
      name: "Connect application — choose application",
    });
    expect(within(stepOne).getByRole("alert")).toHaveTextContent(
      "An identity named billing-api already exists.",
    );
    // Step 1 re-mounted, so query the field afresh.
    const nameAgain = within(stepOne).getByRole("textbox", { name: "Application identity name" });
    expect(nameAgain).toHaveAttribute("aria-invalid", "true");
    await waitFor(() => expect(nameAgain).toHaveFocus());
    expect(mocks.toast.error).not.toHaveBeenCalled();
    // Continue stays blocked until the name changes.
    fireEvent.click(within(stepOne).getByRole("button", { name: "Continue to authentication" }));
    expect(
      screen.queryByRole("dialog", { name: "Connect application — authentication" }),
    ).not.toBeInTheDocument();
    fireEvent.change(nameAgain, { target: { value: "billing-api-2" } });
    expect(within(stepOne).queryByRole("alert")).not.toBeInTheDocument();
  });

  it("caps the name length and counts characters in the hint", async () => {
    const dialog = await openWizard();
    const nameInput = within(dialog).getByRole("textbox", { name: "Application identity name" });
    expect(nameInput).toHaveAttribute("maxlength", "128");
    expect(nameInput).toHaveAccessibleDescription(/0\/128/);
    fireEvent.change(nameInput, { target: { value: "billing-api" } });
    expect(nameInput).toHaveAccessibleDescription(/11\/128/);
  });

  it("asks before discarding a wizard with edits", async () => {
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByRole("button", { name: "Dismiss dialog" }));
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Connect application — choose application" }),
      ).not.toBeInTheDocument(),
    );

    fireEvent.click(screen.getAllByRole("button", { name: "Connect application" })[0]);
    const again = screen.getByRole("dialog", { name: "Connect application — choose application" });
    fireEvent.change(within(again).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    fireEvent.click(within(again).getByRole("button", { name: "Dismiss dialog", hidden: true }));
    const confirm = await screen.findByRole("dialog", { name: "Discard changes?", hidden: true });
    fireEvent.click(within(confirm).getByRole("button", { name: "Keep editing", hidden: true }));
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Discard changes?", hidden: true }),
      ).not.toBeInTheDocument(),
    );
    expect(screen.getByRole("textbox", { name: "Application identity name" })).toHaveValue(
      "billing-api",
    );
  });

  it("masks the token until revealed, offers a download, and gates continue on storage", async () => {
    vi.spyOn(api, "createIdentity").mockResolvedValue({
      identity: {
        name: "deploy-admin",
        kind: "admin",
        namespace: null,
        has_token: true,
        certs: [],
      },
      token: "kms_admin_once",
    });
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:kms-token");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const downloadedNames: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloadedNames.push(this.download);
    });
    const dialog = await openWizard();
    fireEvent.click(within(dialog).getByText("Advanced identity type"));
    await chooseSelectOption(
      within(dialog).getByRole("combobox", { name: "Identity type" }),
      "Administrator",
    );
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "deploy-admin" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    fireEvent.click(screen.getByRole("button", { name: "Create identity credentials" }));

    const saveDialog = await screen.findByRole("dialog", { name: "Save these credentials now" });
    expect(within(saveDialog).queryByText("kms_admin_once")).not.toBeInTheDocument();
    expect(within(saveDialog).getByTestId("token-value")).toHaveTextContent(/^•+$/);
    const reveal = within(saveDialog).getByRole("button", { name: "Reveal token" });
    expect(reveal).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(reveal);
    expect(within(saveDialog).getByTestId("token-value")).toHaveTextContent("kms_admin_once");
    fireEvent.click(within(saveDialog).getByRole("button", { name: "Hide token" }));
    expect(within(saveDialog).queryByText("kms_admin_once")).not.toBeInTheDocument();

    fireEvent.click(within(saveDialog).getByRole("button", { name: "Download .token" }));
    expect(downloadedNames).toEqual(["deploy-admin.token"]);

    expect(within(saveDialog).getByRole("status")).toHaveTextContent(
      "Confirm the credentials are stored to continue.",
    );
    acknowledgeAndContinue(saveDialog);
    expect(screen.getByRole("dialog", { name: "Use the administrator identity" })).toBeVisible();
  });
});

describe("identity list", () => {
  /** The Name cell of every rendered row, in the order they are rendered. */
  function nameColumn(): string[] {
    return [...document.querySelectorAll('table.data tbody td[data-label="Name"]')].map(
      (cell) => cell.textContent ?? "",
    );
  }

  it("reserves the loaded table's column count while loading", async () => {
    let settle: (page: { identities: Identity[]; next_page_token: string }) => void = () => {};
    vi.mocked(api.listIdentities).mockImplementation(
      () =>
        new Promise((resolve) => {
          settle = resolve;
        }),
    );
    render(<IdentitiesPage />);
    const skeletonColumns = document.querySelectorAll("thead th").length;
    expect(skeletonColumns).toBeGreaterThan(0);

    settle({ identities: [identity("alpha")], next_page_token: "" });
    await screen.findByText("alpha");
    // An admin sees a select-all cell as well as the actions gutter; the
    // skeleton has to reserve both or the columns shift on arrival.
    expect(document.querySelectorAll("thead th")).toHaveLength(skeletonColumns);
  });

  it("names the bound namespace as a typed identifier, not a one-off chip", async () => {
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [identity("alpha")],
      next_page_token: "",
    });
    render(<IdentitiesPage />);
    const row = (await screen.findByText("alpha")).closest("tr") as HTMLElement;
    const cell = within(row).getByText("prod/billing");

    // The rest of the row is badges; a .chip beside them was a second chip
    // system, four pixels taller and in a different typeface.
    expect(cell.closest(".chip")).toBeNull();
    expect(cell.closest(".ident")).toHaveAttribute("data-kind", "ns");
  });

  it("reorders the loaded page from a column header and records the sort in the URL", async () => {
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [identity("zeta"), identity("alpha")],
      next_page_token: "",
    });
    const { rerender } = render(<IdentitiesPage />);
    await screen.findByText("zeta");
    expect(nameColumn()).toEqual(["zeta", "alpha"]);
    expect(screen.getByTestId("table-summary")).toHaveTextContent("Showing 2 of 2 identities");

    fireEvent.click(screen.getByRole("button", { name: "Name" }));
    expect(mocks.replace).toHaveBeenLastCalledWith(
      { pathname: "/identities", query: { sort: "name", dir: "asc" } },
      undefined,
      { shallow: true, scroll: false },
    );

    // The URL is the source of truth, so land the router on what the click asked for.
    mocks.query = { sort: "name", dir: "asc" };
    rerender(<IdentitiesPage />);
    expect(nameColumn()).toEqual(["alpha", "zeta"]);
    expect(screen.getByRole("button", { name: "Name" }).closest("th")).toHaveAttribute(
      "aria-sort",
      "ascending",
    );
  });

  it("pages forward with the server token and shows the page number", async () => {
    const listIdentities = vi
      .mocked(api.listIdentities)
      .mockImplementation(async (_size, token) =>
        token === "page-2"
          ? { identities: [identity("second")], next_page_token: "" }
          : { identities: [identity("first")], next_page_token: "page-2" },
      );
    render(<IdentitiesPage />);
    await screen.findByText("first");

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText("second");
    expect(screen.getByText("Page 2")).toBeVisible();
    expect(listIdentities).toHaveBeenLastCalledWith(100, "page-2", expect.anything());
  });

  it("locates every identity bound to a linked namespace across pages", async () => {
    mocks.query = { env: "prod", app: "billing" };
    const revoked = identity("revoked-match", { disabled: true });
    const listIdentities = vi.mocked(api.listIdentities).mockImplementation(async (_size, token) =>
      token === "page-2"
        ? {
            identities: [
              revoked,
              identity("elsewhere", { namespace: { env: "dev", app: "billing" } }),
            ],
            next_page_token: "",
          }
        : {
            identities: [identity("active-match"), identity("unbound", { namespace: null })],
            next_page_token: "page-2",
          },
    );

    render(<IdentitiesPage />);
    expect(await screen.findByText("active-match")).toBeVisible();
    expect(screen.getByText("revoked-match")).toBeVisible();
    expect(screen.queryByText("elsewhere")).toBeNull();
    expect(screen.queryByText("unbound")).toBeNull();
    expect(screen.queryByRole("button", { name: "Next page" })).toBeNull();
    expect(listIdentities).toHaveBeenNthCalledWith(1, 200, undefined, expect.anything());
    expect(listIdentities).toHaveBeenNthCalledWith(2, 200, "page-2", expect.anything());
    expect(screen.getByText(/including revoked identities/i)).toBeVisible();
  });

  it("shows scoped empty and retryable failure states", async () => {
    mocks.query = { env: "prod", app: "billing" };
    vi.mocked(api.listIdentities)
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce({
        identities: [],
        next_page_token: "",
      });
    render(<IdentitiesPage />);
    expect(await screen.findByText("Could not locate bound identities")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("No identities bound to prod/billing")).toBeVisible();
  });

  it("steps back to page 1 after revoking the last identity on page 2", async () => {
    let revoked = false;
    const listIdentities = vi
      .mocked(api.listIdentities)
      .mockImplementation(async (_size, token) => {
        if (token === "page-2") {
          return { identities: revoked ? [] : [identity("second")], next_page_token: "" };
        }
        return { identities: [identity("first")], next_page_token: revoked ? "" : "page-2" };
      });
    vi.spyOn(api, "revokeIdentity").mockImplementation(async () => {
      revoked = true;
      return {};
    });
    render(<IdentitiesPage />);
    await screen.findByText("first");
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    const row = (await screen.findByText("second")).closest("tr") as HTMLElement;

    fireEvent.click(within(row).getByRole("button", { name: "More actions for second" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Revoke identity" }));
    const confirm = await screen.findByRole("dialog", { name: "Revoke identity?" });
    const revoke = within(confirm).getByRole("button", { name: "Revoke identity" });
    // Irreversible and fleet-affecting: the identity name must be typed first.
    expect(revoke).toBeDisabled();
    fireEvent.change(within(confirm).getByRole("textbox"), { target: { value: "secon" } });
    expect(revoke).toBeDisabled();
    fireEvent.change(within(confirm).getByRole("textbox"), { target: { value: "second" } });
    expect(revoke).toBeEnabled();
    fireEvent.click(revoke);

    await screen.findByText("first");
    await waitFor(() => expect(screen.queryByText("Page 2")).not.toBeInTheDocument());
    expect(listIdentities).toHaveBeenLastCalledWith(100, undefined, expect.anything());
    expect(api.revokeIdentity).toHaveBeenCalledWith("second");
  });

  it("shortens a full fingerprint so the certificates table fits its modal", async () => {
    const fingerprint = "a".repeat(64);
    const withCert = identity("cert-owner", {
      certs: [{ ...cert("0123456789abcdef"), fingerprint }],
    });
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [withCert],
      next_page_token: "",
    });
    mocks.namespaces = [namespace(["mtls"])];
    render(<IdentitiesPage />);
    const row = (await screen.findByText("cert-owner")).closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Certificates" }));
    const certsDialog = screen.getByRole("dialog", { name: "Certificates — cert-owner" });

    // 64 unbreakable hex characters is a ~480px box in a 680px modal body: the
    // cell shows a prefix and keeps the whole value in its tooltip.
    expect(within(certsDialog).queryByText(fingerprint)).toBeNull();
    const cell = within(certsDialog).getByText("aaaaaaaaaaaa…");
    expect(cell).toHaveAttribute("title", fingerprint);
    // The serial is shortened the same way and stays copyable in full.
    expect(within(certsDialog).getByText("0123456789ab…")).toHaveAttribute(
      "title",
      "0123456789abcdef",
    );
    expect(within(certsDialog).getByRole("button", { name: "Copy serial" })).toBeVisible();
  });

  it("keeps the certificates modal open beneath the revoke confirmation", async () => {
    const withCert = identity("cert-owner", { certs: [cert("1234")] });
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [withCert],
      next_page_token: "",
    });
    mocks.namespaces = [namespace(["mtls"])];
    const revokeCert = vi.spyOn(api, "revokeCert").mockResolvedValue({});
    render(<IdentitiesPage />);
    const row = (await screen.findByText("cert-owner")).closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Certificates" }));
    const certsDialog = screen.getByRole("dialog", { name: "Certificates — cert-owner" });
    expect(within(certsDialog).getByText("fp-1234")).toBeVisible();
    // The serial is visible and copyable, not hidden in a hover title.
    expect(within(certsDialog).getByRole("columnheader", { name: "Serial" })).toBeVisible();
    expect(within(certsDialog).getByText("1234")).toBeVisible();
    expect(within(certsDialog).getByRole("button", { name: "Copy serial" })).toBeVisible();

    fireEvent.click(within(certsDialog).getByRole("button", { name: "Revoke" }));
    const confirm = screen.getByRole("dialog", { name: "Revoke certificate?" });
    expect(confirm).toHaveTextContent("1234");
    expect(confirm).toHaveTextContent("fp-1234");
    // Base UI keeps the lower dialog mounted (and may mark it inert) while the
    // confirmation is on top, so the query has to include hidden elements.
    expect(
      screen.getByRole("dialog", { name: "Certificates — cert-owner", hidden: true }),
    ).toBeInTheDocument();

    fireEvent.click(within(confirm).getByRole("button", { name: "Revoke certificate" }));
    await waitFor(() => expect(revokeCert).toHaveBeenCalledWith("cert-owner", "1234"));
    await waitFor(() =>
      expect(screen.queryByRole("dialog", { name: "Revoke certificate?" })).not.toBeInTheDocument(),
    );
    expect(screen.getByRole("dialog", { name: "Certificates — cert-owner" })).toBeInTheDocument();
  });

  it("validates the issue-certificate lifetime inline", async () => {
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [identity("cert-owner")],
      next_page_token: "",
    });
    mocks.namespaces = [namespace(["mtls"])];
    const issueCert = vi.spyOn(api, "issueCert");
    render(<IdentitiesPage />);
    const row = (await screen.findByText("cert-owner")).closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Certificates" }));
    const certsDialog = screen.getByRole("dialog", { name: "Certificates — cert-owner" });
    const days = within(certsDialog).getByLabelText("New cert lifetime (days)");
    const issue = within(certsDialog).getByRole("button", { name: "Issue new certificate" });
    expect(issue).toBeEnabled();

    fireEvent.change(days, { target: { value: "99999" } });
    expect(within(certsDialog).queryByRole("alert")).not.toBeInTheDocument();
    // The button stays live: the click reveals the message and focuses the field.
    expect(issue).toBeEnabled();
    // happy-dom does not submit a form from a button click; submit it as the click would.
    fireEvent.submit(issue.closest("form") as HTMLFormElement);
    expect(
      within(certsDialog).getByText("Certificate lifetime must be 3650 days or fewer."),
    ).toBeVisible();
    expect(days).toHaveAttribute("aria-invalid", "true");
    await waitFor(() => expect(days).toHaveFocus());
    expect(issueCert).not.toHaveBeenCalled();
  });
});

describe("IdentitiesPage query prefill", () => {
  it("marks and scrolls to the identity named by ?name= once the list has loaded", async () => {
    mocks.query = { name: "second" };
    vi.mocked(api.listIdentities).mockResolvedValue({
      identities: [identity("first"), identity("second")],
      next_page_token: "",
    });
    const scrollIntoView = vi.fn();
    Element.prototype.scrollIntoView = scrollIntoView;

    render(<IdentitiesPage />);
    const row = (await screen.findByText("second")).closest("tr") as HTMLElement;
    expect(row).toHaveAttribute("aria-current", "true");
    expect(screen.getByText("first").closest("tr")).not.toHaveAttribute("aria-current");
    await waitFor(() => expect(scrollIntoView).toHaveBeenCalledTimes(1));
    expect(scrollIntoView.mock.instances[0]).toBe(row);
    // No create dialog: `name` alone never opens the wizard.
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("opens the create flow with the namespace prefilled from ?new=1&env=&app=", async () => {
    mocks.query = { new: "1", env: "prod", app: "billing" };
    mocks.namespaces = [namespace(["mtls", "token"])];
    vi.mocked(api.listIdentities).mockResolvedValue({ identities: [], next_page_token: "" });

    render(<IdentitiesPage />);
    const dialog = await screen.findByRole("dialog", {
      name: "Connect application — choose application",
    });
    expect(within(dialog).getByRole("combobox", { name: "Application" })).toHaveTextContent(
      "billing",
    );
    expect(within(dialog).getByRole("combobox", { name: "Environment" })).toHaveTextContent("prod");
  });

  it("filters the list without opening create when env/app are present", async () => {
    mocks.query = { env: "prod", app: "billing" };
    vi.mocked(api.listIdentities).mockResolvedValue({ identities: [], next_page_token: "" });

    render(<IdentitiesPage />);
    await screen.findByText("No identities bound to prod/billing");
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("SDK identity handoff", () => {
  it("waits for namespace methods before opening a prefilled wizard", async () => {
    mocks.query = { new: "1", env: "prod", app: "billing", authMethod: "token" };
    mocks.namespacesLoading = true;
    const view = render(<IdentitiesPage />);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    mocks.namespaces = [namespace(["token"])];
    mocks.namespacesLoading = false;
    view.rerender(<IdentitiesPage />);
    const dialog = await screen.findByRole("dialog", {
      name: "Connect application — choose application",
    });
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    expect(screen.getByRole("checkbox", { name: /Bearer token/ })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: /mTLS client certificate/ })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: /External CA/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
  });

  it.each([
    { requested: "token", accepted: ["mtls", "token"], expected: "token" },
    { requested: "mtls", accepted: ["token"], expected: "token" },
    { requested: "token", accepted: ["mtls"], expected: "mtls" },
  ] as const)(
    "prefills $requested with accepted methods $accepted",
    async ({ requested, accepted, expected }) => {
      mocks.query = { new: "1", env: "prod", app: "billing", authMethod: requested };
      mocks.namespaces = [namespace([...accepted])];
      render(<IdentitiesPage />);
      const dialog = await screen.findByRole("dialog", {
        name: "Connect application — choose application",
      });
      fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
        target: { value: "billing-api" },
      });
      fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
      const auth = screen.getByRole("dialog", { name: "Connect application — authentication" });
      expect(within(auth).getByRole("checkbox", { name: /Bearer token/ })).toHaveAttribute(
        "aria-checked",
        String(expected === "token"),
      );
      expect(
        within(auth).getByRole("checkbox", { name: /mTLS client certificate/ }),
      ).toHaveAttribute("aria-checked", String(expected === "mtls"));
      expect(
        within(auth).getByRole("button", { name: "Create application credentials" }),
      ).toBeEnabled();
    },
  );

  it.each([
    "/applications/environment?app=billing&env=prod&schema_version=2&connect=1&authMethod=token",
    "//outside.example",
  ])("offers a safe continuation only after credentials are saved (%s)", async (returnTo) => {
    mocks.query = { new: "1", env: "prod", app: "billing", authMethod: "token", returnTo };
    mocks.namespaces = [namespace(["token"])];
    vi.spyOn(api, "createIdentity").mockResolvedValue({
      identity: {
        name: "billing-api",
        kind: "client",
        namespace: { env: "prod", app: "billing" },
        has_token: true,
        certs: [],
      },
      token: "kms_once",
    });
    render(<IdentitiesPage />);
    const dialog = await screen.findByRole("dialog", {
      name: "Connect application — choose application",
    });
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Application identity name" }), {
      target: { value: "billing-api" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue to authentication" }));
    fireEvent.click(screen.getByRole("button", { name: "Create application credentials" }));
    const save = await screen.findByRole("dialog", { name: "Save these credentials now" });
    expect(screen.queryByRole("link", { name: /Continue connecting/ })).not.toBeInTheDocument();
    acknowledgeAndContinue(save);
    if (returnTo.startsWith("//")) {
      expect(screen.queryByRole("link", { name: /Continue connecting/ })).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Done" })).toBeVisible();
    } else {
      expect(
        screen.getByRole("link", { name: "Continue connecting prod/billing" }),
      ).toHaveAttribute("href", returnTo);
    }
  });
});
