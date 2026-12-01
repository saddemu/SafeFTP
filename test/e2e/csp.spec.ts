import { expect, test } from "./fixtures";

const PAGES = [
	"/",
	"/iso/",
	"/iso/linux/",
	"/iso/linux/many/?page=2",
	"/media/films/",
	"/no/such/page",
];

type Recorded = { __csp: string[] };

test.beforeEach(async ({ page }) => {
	await page.addInitScript(() => {
		const w = window as unknown as Recorded;
		w.__csp = [];
		document.addEventListener("securitypolicyviolation", (e) => {
			w.__csp.push(`${e.violatedDirective} ${e.blockedURI}`);
		});
	});
});

for (const path of PAGES) {
	test(`no CSP violation on ${path}`, async ({ page }) => {
		const res = await page.goto(path);
		expect(res?.headers()["content-security-policy"]).toContain(
			"require-trusted-types-for 'script'",
		);
		await page.waitForLoadState("load");
		// Exercise the scripted paths: the shortcut and the copy enhancement.
		await page.keyboard.press("/");
		await expect(page.locator("#q")).toBeFocused();
		expect(
			await page.evaluate(() => (window as unknown as Recorded).__csp),
		).toEqual([]);
	});
}

test("copy enhancement and fallback cause no CSP violation", async ({
	page,
	context,
	browserName,
}) => {
	if (browserName === "chromium") {
		await context.grantPermissions(["clipboard-write"]);
	}
	await page.goto("/iso/linux/");
	const link = page.locator("tr", { hasText: "hello.txt" }).locator("a.copy");
	await link.click();
	await expect(link).toHaveClass(/copied/);
	// Force the fallback path on the next click.
	await page.evaluate(() => {
		Object.defineProperty(navigator, "clipboard", { value: undefined });
	});
	await link.click();
	await expect(page.locator("label.copy-fallback input")).toBeFocused();
	expect(
		await page.evaluate(() => (window as unknown as Recorded).__csp),
	).toEqual([]);
});
