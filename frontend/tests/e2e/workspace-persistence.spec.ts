import { expect, test } from "@playwright/test";
import { incidentState, mockConsole } from "./fakes/console-api";

// The application and environment an operator picked follow them across the
// resource pages, including a bare arrival (typed URL, reload, a "Back to…"
// link): the page resumes the workspace by writing it into its URL.
test("keeps the selected application and environment across pages", async ({ page }) => {
  await mockConsole(page, incidentState());

  await page.goto("/secrets?env=prod&app=gradethis");
  await expect(page.getByRole("link", { name: "db_password" })).toBeVisible();

  for (const path of ["/parameters", "/secrets", "/releases"]) {
    await page.goto(path);
    await expect(page).toHaveURL(
      (url) =>
        url.pathname === path &&
        url.searchParams.get("app") === "gradethis" &&
        url.searchParams.get("env") === "prod",
    );
    await expect(page.getByRole("combobox", { name: "Application" }).first()).toHaveText(
      "gradethis",
    );
    await expect(page.getByRole("combobox", { name: "Environment" }).first()).toHaveText("prod");
  }
});

test("switches apps from the sidebar and restores the prior scope with Back", async ({
  page,
  isMobile,
}) => {
  const state = incidentState();
  state.namespaces.dev.namespace.app = "billing";
  await mockConsole(page, state);
  await page.goto("/secrets?env=prod&app=gradethis&q=db");
  await expect(page.getByRole("link", { name: "db_password" })).toBeVisible();
  if (isMobile) await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("combobox", { name: "Switch workspace, gradethis, prod" }).click();
  const search = page.getByPlaceholder("Find app or environment…");
  await search.fill("billing");
  await expect(page.getByRole("option")).toHaveCount(1);
  await search.press("Enter");
  await expect(page).toHaveURL("/secrets?env=dev&app=billing");
  await expect(page.getByRole("combobox", { name: "Application" }).first()).toHaveText("billing");
  await expect(page.getByRole("combobox", { name: "Environment" }).first()).toHaveText("dev");
  await page.goBack();
  await expect(page.getByRole("link", { name: "db_password" })).toBeVisible();
});

test("switches environments within an application drill-down", async ({ page, isMobile }) => {
  await mockConsole(page, incidentState());
  await page.goto("/applications/environment?app=gradethis&env=prod");
  if (isMobile) await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("combobox", { name: "Switch workspace, gradethis, prod" }).click();
  await page.getByRole("option", { name: /gradethis\s*dev/ }).click();
  await expect(page).toHaveURL(
    (url) => url.pathname === "/applications/environment" && url.searchParams.get("env") === "dev",
  );
  await expect(page.getByRole("combobox", { name: "Environment", exact: true })).toHaveText("dev");
});
