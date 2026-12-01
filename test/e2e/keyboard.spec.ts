import { expect, test } from "./fixtures";

// WebKit, like Safari with its default "Press Tab to highlight each item" off,
// moves focus to links only with Option+Tab, the keyboard user's path there.
function tabKey(browserName: string): string {
	return browserName === "webkit" ? "Alt+Tab" : "Tab";
}

// Describes the focused element so the visited order can be compared.
function describeFocus(): { key: string; outline: string } {
	const el = document.activeElement;
	if (!(el instanceof HTMLElement)) return { key: "none", outline: "none" };
	const outline = getComputedStyle(el).outlineStyle;
	const row = el.closest("tbody tr");
	const firstRow = row !== null && row === document.querySelector("tbody tr");
	let key = `${el.tagName.toLowerCase()}`;
	if (el.classList.contains("skip")) key = "skip";
	else if (el.classList.contains("site-name")) key = "site-name";
	else if (el.closest("nav.sections")) key = `nav:${el.textContent}`;
	else if (el.id === "q") key = "q";
	else if (el.closest("form.search") && el.tagName === "BUTTON") key = "submit";
	else if (el.closest("h1.crumbs")) key = `crumb:${el.getAttribute("href")}`;
	else if (firstRow && el.classList.contains("name")) key = "row1:name";
	else if (firstRow && el.classList.contains("dl")) key = "row1:dl";
	else if (firstRow && el.classList.contains("copy")) key = "row1:copy";
	return { key, outline };
}

test("the first Tab reaches the skip link and Enter moves focus to #main", async ({
	page,
	browserName,
}) => {
	await page.goto("/media/films/");
	await page.keyboard.press(tabKey(browserName));
	await expect(page.locator("a.skip")).toBeFocused();
	await expect(page.locator("a.skip")).toBeInViewport();
	await page.keyboard.press("Enter");
	await expect(page.locator("#main")).toBeFocused();
});

test("Tab visits the controls in order, each with a visible focus outline", async ({
	page,
	browserName,
}) => {
	await page.goto("/media/films/");
	const want = [
		"skip",
		"site-name",
		"nav:iso",
		"nav:media",
		"q",
		"submit",
		"crumb:/",
		"crumb:/media/",
		"crumb:/media/films/",
		"row1:name",
		"row1:dl",
		"row1:copy",
	];
	const seen: { key: string; outline: string }[] = [];
	for (let i = 0; i < 20 && seen.at(-1)?.key !== "row1:copy"; i++) {
		await page.keyboard.press(tabKey(browserName));
		seen.push(await page.evaluate(describeFocus));
	}
	const keys = seen.map((s) => s.key);
	const relevant = keys.filter((k) => want.includes(k));
	expect(relevant).toEqual(want);
	for (const s of seen.filter((x) => want.includes(x.key))) {
		expect(s.outline, `outline of ${s.key}`).not.toBe("none");
	}
});
