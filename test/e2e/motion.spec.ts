import { expect, test } from "./fixtures";

test("reduced motion: nothing transitions", async ({ page }) => {
	await page.emulateMedia({ reducedMotion: "reduce" });
	await page.goto("/iso/linux/");
	expect(
		await page.evaluate(
			() => matchMedia("(prefers-reduced-motion: no-preference)").matches,
		),
	).toBe(false);
	const copy = page.locator("tr", { hasText: "hello.txt" }).locator("a.copy");
	await expect(copy).toHaveCSS("transition-duration", "0s");
	for (const svg of await copy.locator("svg").all()) {
		await expect(svg).toHaveCSS("transition-duration", "0s");
	}
	const after = await page
		.locator("tbody tr td")
		.first()
		.evaluate((td) => getComputedStyle(td, "::after").transitionDuration);
	expect(after).toBe("0s");
});

test("no-preference: every duration is within 120-200ms", async ({
	page,
	context,
	browserName,
}) => {
	if (browserName === "chromium") {
		await context.grantPermissions(["clipboard-write"]);
	}
	await page.emulateMedia({ reducedMotion: "no-preference" });
	await page.goto("/iso/linux/");
	const copy = page.locator("tr", { hasText: "hello.txt" }).locator("a.copy");
	await copy.click();
	await expect(copy.locator(".tip")).toHaveCount(1);
	const durations = await page.evaluate(() => {
		const out: { where: string; ms: number }[] = [];
		const toMs = (v: string) =>
			v.endsWith("ms") ? Number.parseFloat(v) : Number.parseFloat(v) * 1000;
		for (const el of document.querySelectorAll("*")) {
			for (const pseudo of [null, "::before", "::after"]) {
				const value = getComputedStyle(el, pseudo).transitionDuration;
				for (const part of value.split(",")) {
					const ms = toMs(part.trim());
					if (ms !== 0) {
						out.push({
							where: `${el.tagName.toLowerCase()}.${el.getAttribute("class") ?? ""}${pseudo ?? ""}`,
							ms,
						});
					}
				}
			}
		}
		return out;
	});
	// The row background, both icon glyphs and the tip animate.
	expect(durations.length).toBeGreaterThanOrEqual(4);
	for (const d of durations) {
		expect(d.ms, d.where).toBeGreaterThanOrEqual(120);
		expect(d.ms, d.where).toBeLessThanOrEqual(200);
	}
});
