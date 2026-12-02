import type { Locator, Page } from "@playwright/test";
import {
	abs,
	expect,
	expectCopiedLifecycle,
	readClipboard,
	test,
} from "./fixtures";

const PATH = "/iso/linux/hello.txt";

function copyIcon(page: Page, name = "hello.txt"): Locator {
	return page.locator("tr", { hasText: name }).locator("a.copy");
}

async function expectFallback(page: Page, link: Locator, url: string) {
	const input = page.locator("label.copy-fallback input");
	await expect(input).toHaveCount(1);
	await expect(input).toBeFocused();
	await expect(input).toHaveValue(url);
	await expect(input).toHaveAttribute("readonly", "");
	await expect(
		page.getByRole("textbox", { name: "Copy this link:" }),
	).toHaveValue(url);
	const sel = await input.evaluate((el: HTMLInputElement) => ({
		len: el.value.length,
		span: (el.selectionEnd ?? 0) - (el.selectionStart ?? 0),
	}));
	expect(sel.span).toBe(sel.len);
	expect(sel.len).toBe(url.length);
	await expect(link).not.toHaveClass(/copied/);
	await expect(page.locator(".tip")).toHaveCount(0);
}

test.describe("granted", () => {
	test("clipboard holds the absolute URL (chromium)", async ({
		page,
		context,
		browserName,
		baseURL,
	}) => {
		test.skip(browserName !== "chromium", "clipboard-read is chromium-only");
		await context.grantPermissions(["clipboard-read", "clipboard-write"]);
		await page.goto("/iso/linux/");
		await copyIcon(page).click();
		await expect(copyIcon(page)).toHaveClass(/copied/);
		expect(await readClipboard(context)).toBe(abs(baseURL, PATH));
	});

	test("status is announced outside the link and the name is unchanged", async ({
		page,
		context,
		browserName,
	}) => {
		if (browserName === "chromium") {
			await context.grantPermissions(["clipboard-write"]);
		}
		await page.goto("/iso/linux/");
		const link = copyIcon(page);
		await expect(link).toHaveAccessibleName("Copy direct link to hello.txt");
		await link.click();
		await expect(link).toHaveClass(/copied/);
		await expect(link).toHaveAccessibleName("Copy direct link to hello.txt");
		await expect(page.getByRole("status")).toHaveText("copied");
		await expect(page.locator("a [role=status], a [aria-live]")).toHaveCount(0);

		// Repeated clicks reuse one tip and one live region.
		await link.click();
		const clickedAt = Date.now();
		await link.click();
		await expect(link).toHaveClass(/copied/);
		await expect(page.locator(".tip")).toHaveCount(1);
		await expect(page.getByRole("status")).toHaveCount(1);
		await expect(page.getByRole("status")).toHaveText("copied");
		await expect(link).toHaveAccessibleName("Copy direct link to hello.txt");
		await expect(page.locator("label.copy-fallback")).toHaveCount(0);

		await expectCopiedLifecycle(link, clickedAt);
		await expect(page.locator(".tip")).toHaveCount(0);
		await expect(page.getByRole("status")).toHaveText("");
	});

	test("a repeated copy empties the live region before refilling it", async ({
		page,
		context,
		browserName,
	}) => {
		if (browserName === "chromium") {
			await context.grantPermissions(["clipboard-write"]);
		}
		await page.goto("/iso/linux/");
		// Record every text the region takes: a screen reader only announces a
		// change, so the same text twice needs an empty state in between.
		await page.evaluate(() => {
			const region = document.querySelector("body > div.vh[role=status]");
			const w = window as unknown as { __texts: string[] };
			w.__texts = [];
			new MutationObserver(() => {
				w.__texts.push(region?.textContent ?? "");
			}).observe(region as Node, {
				childList: true,
				characterData: true,
				subtree: true,
			});
		});
		const link = copyIcon(page);
		await link.click();
		await expect(page.getByRole("status")).toHaveText("copied");
		await link.click();
		await expect
			.poll(() =>
				page.evaluate(
					() => (window as unknown as { __texts: string[] }).__texts,
				),
			)
			.toEqual(["copied", "", "copied"]);
	});

	test("the first-row tip is not clipped by the table wrapper", async ({
		page,
		context,
		browserName,
	}) => {
		if (browserName === "chromium") {
			await context.grantPermissions(["clipboard-write"]);
		}
		await page.goto("/media/films/");
		const link = page.locator("tbody tr").first().locator("a.copy");
		await link.click();
		const tip = link.locator(".tip");
		await expect(tip).toHaveCSS("opacity", "1");
		const t = await tip.boundingBox();
		const w = await page.locator(".table-wrap").boundingBox();
		if (!t || !w) throw new Error("missing box");
		expect(t.height).toBeGreaterThan(0);
		expect(t.y).toBeGreaterThanOrEqual(w.y);
		expect(t.x).toBeGreaterThanOrEqual(w.x);
		// The tip is flush with the wrapper's right edge; allow subpixel rounding.
		expect(t.y + t.height).toBeLessThanOrEqual(w.y + w.height + 0.5);
		expect(t.x + t.width).toBeLessThanOrEqual(w.x + w.width + 0.5);
	});
});

test.describe("denied", () => {
	test.beforeEach(async ({ page }) => {
		await page.addInitScript(() => {
			Object.defineProperty(Clipboard.prototype, "writeText", {
				configurable: true,
				value: () =>
					Promise.reject(new DOMException("denied", "NotAllowedError")),
			});
		});
	});

	test("shows one pre-selected fallback input", async ({ page, baseURL }) => {
		await page.goto("/iso/linux/");
		const link = copyIcon(page);
		await link.click();
		await expectFallback(page, link, abs(baseURL, PATH));
		await link.click();
		await expectFallback(page, link, abs(baseURL, PATH));
	});
});

test.describe("denied, concurrent", () => {
	test("a double click shows one fallback input", async ({ page, baseURL }) => {
		await page.addInitScript(() => {
			// Two writes are in flight at once; both reject.
			Object.defineProperty(Clipboard.prototype, "writeText", {
				configurable: true,
				value: () =>
					new Promise((_, reject) =>
						setTimeout(
							() => reject(new DOMException("denied", "NotAllowedError")),
							50,
						),
					),
			});
		});
		await page.goto("/iso/linux/");
		const link = copyIcon(page);
		await link.dblclick();
		await expectFallback(page, link, abs(baseURL, PATH));
	});
});

test.describe("missing", () => {
	test.beforeEach(async ({ page }) => {
		await page.addInitScript(() => {
			delete (Navigator.prototype as { clipboard?: unknown }).clipboard;
		});
	});

	test("shows one pre-selected fallback input", async ({ page, baseURL }) => {
		await page.goto("/iso/linux/");
		expect(await page.evaluate(() => "clipboard" in navigator)).toBe(false);
		const link = copyIcon(page);
		await link.click();
		await expectFallback(page, link, abs(baseURL, PATH));
		await link.click();
		await link.click();
		await expectFallback(page, link, abs(baseURL, PATH));
	});
});

test("modifier and middle clicks keep the default link behaviour", async ({
	page,
}) => {
	await page.goto("/iso/linux/");
	// A window-level listener runs after the page's document-level handler:
	// it records whether the page prevented the default, then prevents it so
	// no new tab or download starts.
	await page.evaluate(() => {
		const w = window as unknown as { __prevented: boolean[] };
		w.__prevented = [];
		for (const type of ["click", "auxclick"]) {
			window.addEventListener(type, (e) => {
				if (!(e.target instanceof Element) || !e.target.closest("a.copy"))
					return;
				w.__prevented.push(e.defaultPrevented);
				e.preventDefault();
			});
		}
	});
	const link = copyIcon(page);
	const recorded = () =>
		page.evaluate(
			() => (window as unknown as { __prevented: boolean[] }).__prevented,
		);
	const reset = () =>
		page.evaluate(() => {
			(window as unknown as { __prevented: boolean[] }).__prevented = [];
		});

	for (const modifiers of [["Shift"], ["Alt"], ["ControlOrMeta"]] as const) {
		await reset();
		await link.click({ modifiers: [...modifiers] });
		expect(await recorded()).toEqual([false]);
	}
	await reset();
	await link.click({ button: "middle" });
	expect(await recorded()).toEqual([false]);

	// A synthetic click carrying button 1 (the auxclick path above never
	// reaches the click listener) is ignored by the button guard.
	await reset();
	await link.evaluate((el) => {
		el.dispatchEvent(
			new MouseEvent("click", { bubbles: true, cancelable: true, button: 1 }),
		);
	});
	expect(await recorded()).toEqual([false]);

	await expect(link).not.toHaveClass(/copied/);
	await expect(page.locator(".tip")).toHaveCount(0);
	await expect(page.locator("label.copy-fallback")).toHaveCount(0);
	await expect(page).toHaveURL(/\/iso\/linux\/$/);
});
