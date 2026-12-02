import { expect, test } from "./fixtures";

test("home -> iso/ -> linux/ and the breadcrumb leads back", async ({
	page,
}) => {
	await page.goto("/");
	await page.locator("a.name", { hasText: "iso/" }).click();
	await expect(page).toHaveURL(/\/iso\/$/);
	await page.locator("a.name", { hasText: "linux/" }).click();
	await expect(page).toHaveURL(/\/iso\/linux\/$/);

	const crumbs = page.locator("h1.crumbs a");
	await expect(crumbs).toHaveCount(3);
	await expect(crumbs.nth(1)).toHaveText("iso");
	await expect(crumbs.nth(2)).toHaveText("linux");
	await crumbs.nth(1).click();
	await expect(page).toHaveURL(/\/iso\/$/);
	await page.locator("h1.crumbs a").first().click();
	await expect(page).toHaveURL(/:\d+\/$/);
	await expect(page.locator("a.name")).toHaveText(["iso/", "media/"]);
});

test("the active section has aria-current", async ({ page }) => {
	await page.goto("/iso/linux/");
	const nav = page.getByRole("navigation", { name: "Sections" });
	await expect(nav.locator("a[aria-current]")).toHaveCount(1);
	await expect(nav.getByRole("link", { name: "iso" })).toHaveAttribute(
		"aria-current",
		"page",
	);
	await expect(nav.getByRole("link", { name: "media" })).not.toHaveAttribute(
		"aria-current",
	);
});

test("many/ shows 501 items and Next leads to page 2 with one row", async ({
	page,
}) => {
	await page.goto("/iso/linux/many/");
	await expect(page.locator(".count")).toHaveText("501 items");
	await page.getByRole("link", { name: "Next" }).click();
	await expect(page).toHaveURL(/\/iso\/linux\/many\/\?page=2$/);
	await expect(page.locator("tbody tr")).toHaveCount(1);
	await expect(page.locator("tbody a.name")).toHaveText("f500.txt");
	await expect(page.getByRole("link", { name: "Previous" })).toBeVisible();
});

test.describe("Italian", () => {
	// Chromium replaces an extra Accept-Language header with the one derived from
	// the context locale, so the locale is set to match.
	test.use({ extraHTTPHeaders: { "Accept-Language": "it" }, locale: "it" });

	test("Accept-Language: it shows elementi", async ({ page }) => {
		const res = await page.goto("/iso/linux/");
		const sent = await res?.request().allHeaders();
		expect(sent?.["accept-language"]).toMatch(/^it\b/);
		await expect(page.locator("html")).toHaveAttribute("lang", "it");
		await expect(page.locator(".count")).toHaveText("5 elementi");
	});
});
