import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "./fixtures";

const PAGES = ["/", "/iso/linux/", "/media/films/", "/no/such/page"];
const TAGS = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];

for (const path of PAGES) {
	for (const width of [1280, 320]) {
		test(`axe: ${path} at ${width}px has no violations`, async ({ page }) => {
			await page.setViewportSize({ width, height: 720 });
			await page.goto(path);
			const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
			expect(results.violations).toEqual([]);
		});
	}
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
