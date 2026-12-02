import { expect, test } from "./fixtures";

const RLO = "‮";
const BIDI = `${RLO}evil.txt`;
const LONG = `${"a".repeat(251)}.txt`;

test("the U+202E name is isolated in bdi and the row stays left-to-right", async ({
	page,
}) => {
	await page.goto("/media/films/");
	const row = page.locator("tbody tr", { hasText: "evil.txt" });
	const name = row.locator("a.name");
	await expect(name.locator("bdi")).toHaveText(BIDI);
	await expect(name).toHaveAttribute("title", BIDI);
	// Every accessible name that carries the file name isolates it too.
	await expect(row.locator("a.dl .vh bdi")).toHaveText(BIDI);
	await expect(row.locator("a.copy .vh bdi")).toHaveText(BIDI);
	await expect(row).toHaveCSS("direction", "ltr");
	// The name cell holds the bdi-isolated name; the very next cell is the
	// size, so the override does not leak out of the name cell.
	const nameCell = row.locator("td", { has: page.locator("a.name") });
	await expect(row.locator("td")).toHaveCount(4);
	await expect(nameCell.locator("a.name bdi")).toHaveText(BIDI);
	const next = nameCell.locator("xpath=following-sibling::td[1]");
	await expect(next).toHaveClass(/size/);
	await expect(next).toHaveText("5 B");
	await expect(next).toHaveCSS("direction", "ltr");
	const actions = await row
		.locator("td.actions a")
		.evaluateAll((as) => as.map((a) => a.className));
	expect(actions).toEqual(["icon dl", "icon copy"]);
	const icons = await row
		.locator("td.actions a")
		.evaluateAll((as) => as.map((a) => a.getBoundingClientRect().left));
	expect(icons[0]).toBeLessThan(icons[1] ?? 0);
});

test("the 255-byte name is ellipsized at 320px without page overflow", async ({
	page,
}) => {
	await page.setViewportSize({ width: 320, height: 640 });
	await page.goto("/media/films/");
	const name = page.locator("a.name", { hasText: "aaaa" });
	await expect(name).toHaveAttribute("title", LONG);
	await expect(name.locator("bdi")).toHaveText(LONG);
	await expect(name).toHaveCSS("text-overflow", "ellipsis");
	await expect(name).toHaveCSS("white-space", "nowrap");
	const box = await name.evaluate((el) => ({
		scroll: el.scrollWidth,
		client: el.clientWidth,
	}));
	expect(box.scroll).toBeGreaterThan(box.client);
	const doc = await page.evaluate(() => ({
		scroll: document.documentElement.scrollWidth,
		client: document.documentElement.clientWidth,
	}));
	expect(doc.scroll).toBeLessThanOrEqual(doc.client);
});

test("markup-like names render as literal text", async ({ page }) => {
	await page.goto("/media/films/");
	const arrow = page.locator("a.name", { hasText: "x->y" });
	expect(await arrow.evaluate((el) => el.textContent)).toBe("x->y.txt");
	await expect(arrow).toHaveAttribute("title", "x->y.txt");
	const script = page.locator("a.name", { hasText: "script" });
	expect(await script.evaluate((el) => el.textContent)).toBe('a"b<script>.txt');
	await expect(script).toHaveAttribute("title", 'a"b<script>.txt');
	await expect(page.locator("tbody script")).toHaveCount(0);
});
