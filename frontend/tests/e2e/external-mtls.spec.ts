import { expect, test } from "@playwright/test";
import { incidentState, mockConsole } from "./fakes/console-api";

test("register an external client and verify its mapping by keyboard", async ({ page }) => {
  const state = incidentState();
  state.namespaces.prod.namespace.allowed_auth_methods = ["mtls"];
  await mockConsole(page, state);
  const uri = "spiffe://example.org/ns/gradethis/sa/api";
  const identity = {
    name: "client-external",
    kind: "client",
    namespace: { env: "prod", app: "gradethis" },
    external_mtls: true,
  };
  let registered: unknown;
  await page.route("**/api/v1/identities", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    registered = route.request().postDataJSON();
    await route.fulfill({ json: { identity } });
  });
  let configured = false;
  await page.route("**/api/v1/external-mtls", async (route) => {
    await route.fulfill({
      json: {
        revision: configured ? "rotated" : "old",
        anchors: [
          {
            name: "cluster-prod",
            mappings: configured
              ? [
                  {
                    uri,
                    identity: identity.name,
                    last_serial: "1234ab",
                    last_success_unix_ms: 1700000000000,
                  },
                ]
              : [],
          },
        ],
      },
    });
  });

  await page.goto("/identities?new=1&env=prod&app=gradethis");
  const modal = page.getByRole("dialog");
  await modal.getByRole("textbox", { name: "Application identity name" }).fill(identity.name);
  await modal.getByRole("button", { name: "Continue to authentication" }).press("Enter");
  await modal.getByRole("checkbox", { name: /External CA/ }).press("Space");
  const register = modal.getByRole("button", { name: "Register client" });
  await expect(register).toBeEnabled();
  await register.press("Enter");
  await expect(modal.getByText("Pending mapping")).toBeVisible();
  expect(registered).toEqual({
    name: identity.name,
    kind: "client",
    namespace: identity.namespace,
    auth_methods: ["external-mtls"],
    cert_ttl_seconds: 0,
  });
  await expect(modal.getByRole("button", { name: /download/i })).toHaveCount(0);
  await modal.getByRole("textbox", { name: "Certificate URI" }).fill(uri);
  await expect(modal.getByRole("button", { name: "Copy mapping" })).toBeVisible();
  const codeOverflow = () => modal.locator("pre").evaluate((el) => el.scrollWidth - el.clientWidth);
  await expect.poll(codeOverflow).toBeLessThanOrEqual(1);
  await modal.getByRole("button", { name: "Verify connection" }).press("Enter");
  await expect(modal.getByText(/parameter-store whoami/)).toBeVisible();
  await expect.poll(codeOverflow).toBeLessThanOrEqual(1);
  configured = true;
  await modal.getByRole("button", { name: "Refresh mappings" }).press("Enter");
  await expect(modal.getByText("1234ab")).toBeVisible();
  await expect(modal.getByText("Configured")).toBeVisible();
  await expect
    .poll(() => modal.evaluate((el) => el.scrollWidth - el.clientWidth))
    .toBeLessThanOrEqual(1);
  await modal.getByRole("button", { name: "Done" }).press("Enter");
  await expect(modal).toHaveCount(0);
});
