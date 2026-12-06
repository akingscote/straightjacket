import { expect, test } from "@playwright/test";

test("the project subpath supports branding, navigation, search and theme", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("./");
  await expect(
    page.getByRole("heading", { name: "Straightjacket", exact: true }),
  ).toBeVisible();
  await expect(page.locator(".project-logo")).toHaveJSProperty(
    "naturalWidth",
    512,
  );
  await page
    .getByRole("link", { name: "Deploy the lab", exact: false })
    .last()
    .click();
  await expect(page).toHaveURL(/\/straightjacket\/deployment\.html$/);
  await expect(
    page.getByRole("heading", { name: "1. Install and authenticate" }),
  ).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("heading", { name: /^Deploy the lab/, level: 1 }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: /Search/ })
    .first()
    .click();
  await page.locator("#localsearch-input").fill("attribution");
  await expect(
    page
      .locator(".VPLocalSearchBox")
      .getByRole("link", { name: /License and attribution/ })
      .first(),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  const initialTheme = await page.locator("html").getAttribute("class");
  await page.getByRole("switch").first().click();
  await expect(page.locator("html")).not.toHaveAttribute(
    "class",
    initialTheme || "",
  );
  expect(errors).toEqual([]);
});

test("mobile navigation and hero fit a narrow screen", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("./");
  await expect(
    page.getByRole("heading", { name: "Straightjacket", exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page
    .locator(".VPSidebar")
    .getByRole("link", { name: "License and attribution" })
    .click();
  await expect(
    page.getByRole("heading", { name: /^License and attribution/, level: 1 }),
  ).toBeVisible();
});
