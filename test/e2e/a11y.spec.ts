import { expect, expectNoAxeViolations, searchReady, test } from "./fixtures";

const PAGES = ["/", "/iso/linux/", "/media/films/", "/no/such/page"];

for (const path of PAGES) {
	for (const width of [1280, 320]) {
		test(`axe: ${path} at ${width}px has no violations`, async ({ page }) => {
			await page.setViewportSize({ width, height: 720 });
			await page.goto(path);
			await expectNoAxeViolations(page);
		});
	}
}

// The server-rendered search page (the live results are checked in search.spec).
for (const width of [1280, 320]) {
	test(`axe: search results page at ${width}px has no violations`, async ({
		page,
		request,
	}) => {
		await searchReady(request);
		await page.setViewportSize({ width, height: 720 });
		await page.goto("/-/search?q=deb");
		await expect(page.locator(".table-wrap a.name mark")).toHaveText("deb");
		await expectNoAxeViolations(page);
	});

	test(`axe: search page with no match at ${width}px has no violations`, async ({
		page,
		request,
	}) => {
		await searchReady(request);
		await page.setViewportSize({ width, height: 720 });
		await page.goto("/-/search?q=zzqq");
		await expect(page.locator("main")).toContainText("No files match.");
		await expectNoAxeViolations(page);
	});
}

test("the error page heading matches the breadcrumb heading (22px/500)", async ({
	page,
}) => {
	const res = await page.goto("/no/such/page");
	expect(res?.status()).toBe(404);
	const h1 = page.locator("main h1");
	await expect(h1).toHaveText("404 Not found");
	await expect(h1).toHaveCSS("font-size", "22px");
	await expect(h1).toHaveCSS("font-weight", "500");
	await expect(h1).toHaveCSS("margin-top", "0px");
});

test("section links meet the 24x24 target size at 320px (WCAG 2.5.8)", async ({
	page,
}) => {
	await page.setViewportSize({ width: 320, height: 640 });
	await page.goto("/iso/linux/");
	const links = page.locator("nav.sections a");
	await expect(links).toHaveCount(2);
	for (const link of await links.all()) {
		const box = await link.boundingBox();
		if (!box) throw new Error("no box");
		expect(box.width).toBeGreaterThanOrEqual(24);
		expect(box.height).toBeGreaterThanOrEqual(24);
	}
});
