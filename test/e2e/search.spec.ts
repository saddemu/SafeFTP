import { expect, expectNoAxeViolations, searchReady, test } from "./fixtures";

test.beforeEach(async ({ request }) => {
	await searchReady(request);
});

test("typing shows live results with one mark and hides the listing", async ({
	page,
}) => {
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	const live = page.locator("#live-results");
	await expect(live.locator("mark")).toHaveCount(1);
	await expect(live.locator("mark")).toHaveText("deb");
	await expect(live.locator("a.name")).toHaveAttribute(
		"href",
		"/iso/linux/debian.txt",
	);
	await expect(page.locator("main > .heading")).toBeHidden();
	await expect(page.locator(".table-wrap")).toBeHidden();
	await expect(page.locator("nav.pages")).toBeHidden();
	// The count goes to the one page-level polite region.
	await expect(page.getByRole("status")).toHaveText("1 result");
	await expect(page.getByRole("status")).toHaveCount(1);
});

test("fast typing renders only the last query", async ({ page }) => {
	await page.goto("/iso/linux/");
	const queries: string[] = [];
	page.on("request", (req) => {
		const u = new URL(req.url());
		if (u.pathname === "/-/api/search")
			queries.push(u.searchParams.get("q") ?? "");
	});
	await page.locator("#q").pressSequentially("debi", { delay: 30 });
	await expect(page.locator("#live-results mark")).toHaveText("debi");
	// Polled, not a one-shot snapshot: a stray earlier request would show up
	// (and a late one is waited for) instead of racing the assertion.
	await expect.poll(() => queries).toEqual(["debi"]);
});

test("Escape restores the listing", async ({ page }) => {
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	await expect(page.locator("#live-results mark")).toHaveCount(1);
	await page.keyboard.press("Escape");
	await expect(page.locator("#live-results")).toHaveCount(0);
	await expect(page.locator(".table-wrap")).toBeVisible();
	await expect(page.locator("main > .heading")).toBeVisible();
});

test("shrinking to one character restores the listing", async ({ page }) => {
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	await expect(page.locator("#live-results mark")).toHaveCount(1);
	await page.keyboard.press("Backspace");
	await page.keyboard.press("Backspace");
	await expect(page.locator("#live-results")).toHaveCount(0);
	await expect(page.locator(".table-wrap")).toBeVisible();
});

test("no match shows the message", async ({ page }) => {
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("zzqq");
	await expect(page.locator("#live-results")).toContainText("No files match.");
	await expect(page.locator("#live-results mark")).toHaveCount(0);
	await expect(page.getByRole("status")).toHaveText("No files match.");
});

test("a failed fetch shows the error message without console output", async ({
	page,
}) => {
	await page.route("**/-/api/search*", (route) =>
		route.fulfill({ contentType: "application/json", body: "not json" }),
	);
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	await expect(page.getByRole("status")).toHaveText(
		"This search is not valid.",
	);
});

test("Enter opens the server-rendered results", async ({ page }) => {
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	await expect(page.locator("#live-results mark")).toHaveCount(1);
	await page.keyboard.press("Enter");
	await expect(page).toHaveURL(/\/-\/search\?q=deb$/);
	await expect(page.locator("main h1")).toHaveText("Search");
	await expect(page.locator(".table-wrap a.name mark")).toHaveText("deb");
	await expect(page.locator("h2")).toHaveText("iso");
	// The section heading sits outside the horizontally scrolling wrapper.
	await expect(page.locator(".table-wrap h2")).toHaveCount(0);
	await expect(page.locator("#live-results")).toHaveCount(0);
});

test("the keyboard reaches a live result", async ({ page, browserName }) => {
	// WebKit moves focus to links only with Option+Tab.
	const tab = browserName === "webkit" ? "Alt+Tab" : "Tab";
	await page.goto("/iso/linux/");
	await page.keyboard.press("/");
	await expect(page.locator("#q")).toBeFocused();
	await page.keyboard.type("hello");
	await expect(page.locator("#live-results a.name")).toHaveCount(1);
	await page.keyboard.press(tab);
	await page.keyboard.press(tab);
	await expect(page.locator("#live-results a.name")).toBeFocused();
});

for (const width of [1280, 320]) {
	test(`axe: live results at ${width}px`, async ({ page }) => {
		await page.setViewportSize({ width, height: 720 });
		await page.goto("/iso/linux/");
		await page.locator("#q").pressSequentially("deb");
		await expect(page.locator("#live-results mark")).toHaveCount(1);
		// Contrast is only meaningful once the fade-in has finished.
		await page.evaluate(() =>
			Promise.all(document.getAnimations().map((a) => a.finished)),
		);
		await expectNoAxeViolations(page);
	});
}

test("reduced motion: live results do not animate", async ({ page }) => {
	await page.emulateMedia({ reducedMotion: "reduce" });
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	const item = page.locator("#live-results li").first();
	await expect(item).toBeVisible();
	await expect(item).toHaveCSS("animation-name", "none");
	await expect(item).toHaveCSS("transition-duration", "0s");
});

test("no-preference: live results fade in within 120-200ms", async ({
	page,
}) => {
	await page.emulateMedia({ reducedMotion: "no-preference" });
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	const item = page.locator("#live-results li").first();
	await expect(item).toBeVisible();
	await expect(item).toHaveCSS("animation-duration", "0.16s");
	await expect(item).toHaveCSS("animation-timing-function", "ease-out");
});

test("a hostile name is rendered as text inside bdi", async ({ page }) => {
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("script");
	const name = page.locator("#live-results a.name");
	await expect(name).toHaveCount(1);
	await expect(name.locator("bdi")).toHaveText('/media/films/a"b<script>.txt');
	await expect(name.locator("mark")).toHaveText("script");
	await expect(page.locator("#live-results script")).toHaveCount(0);
	await expect(name).toHaveAttribute(
		"href",
		"/media/films/a%22b%3Cscript%3E.txt",
	);
});

test("live search shows a bidi override visibly, href intact", async ({
	page,
}) => {
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("invoice");
	const name = page.locator("#live-results a.name");
	await expect(name).toHaveCount(1);
	await expect(name.locator("bdi")).toHaveText(
		"/media/films/invoice⟨U+202E⟩fdp.exe",
	);
	await expect(name.locator("mark")).toHaveText("invoice");
	await expect(name).toHaveAttribute(
		"title",
		"/media/films/invoice⟨U+202E⟩fdp.exe",
	);
	await expect(name).toHaveAttribute(
		"href",
		"/media/films/invoice%E2%80%AEfdp.exe",
	);
	expect(await name.evaluate((el) => el.textContent)).not.toContain("\u202e");
	// The server-rendered results page does the same.
	await page.goto("/-/search?q=invoice");
	const server = page.locator("a.name", { hasText: "invoice" });
	await expect(server.locator("bdi")).toHaveText(
		"/media/films/invoice⟨U+202E⟩fdp.exe",
	);
	await expect(server).toHaveAttribute(
		"href",
		"/media/films/invoice%E2%80%AEfdp.exe",
	);
});

test("the stagger delays rise from n1 to n7 and stay within 120ms", async ({
	page,
}) => {
	await page.emulateMedia({ reducedMotion: "no-preference" });
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("many");
	await expect(page.locator("#live-results li.n7").first()).toBeAttached();
	const delays = await page.locator("#live-results li").evaluateAll((lis) =>
		["n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7"].map((cls) => {
			const li = lis.find((el) => el.classList.contains(cls));
			return li ? Number.parseFloat(getComputedStyle(li).animationDelay) : NaN;
		}),
	);
	expect(delays[0]).toBe(0);
	for (let i = 1; i < delays.length; i++) {
		expect(delays[i]).toBeGreaterThan(delays[i - 1] ?? Number.NaN);
	}
	// Seconds: the last step is exactly 120ms.
	expect(delays[7]).toBeCloseTo(0.12, 5);
});

const STUB = {
	q: "deb",
	total: 5,
	message: "",
	groups: [
		{
			section: "iso",
			items: [
				{
					name: "a",
					path: "/iso/a",
					href: "javascript:alert(1)",
					segments: [{ text: "a", hit: false }],
				},
				{
					name: "b",
					path: "/iso/b",
					href: "//evil.example/x",
					segments: [{ text: "b", hit: false }],
				},
				{
					name: "c",
					path: "/iso/c",
					href: "/\\evil.example/x",
					segments: [{ text: "c", hit: false }],
				},
				{
					name: "d",
					path: "/iso/d",
					href: "/ok/d",
					segments: [{ text: "d", hit: true }],
				},
				{ name: 7, path: "/iso/e", href: "/ok/e", segments: [] },
				{
					name: "f",
					path: "/iso/f",
					href: "/ok/f",
					segments: [{ text: 1, hit: "yes" }],
				},
				{
					name: "g",
					path: "/iso/g",
					href: "/\t/evil.example/g",
					segments: [{ text: "g", hit: false }],
				},
			],
		},
		{ section: 5, items: [] },
	],
};

test("hostile hrefs and malformed items are never rendered as links", async ({
	page,
}) => {
	await page.route("**/-/api/search*", (route) =>
		route.fulfill({
			contentType: "application/json",
			body: JSON.stringify(STUB),
		}),
	);
	await page.goto("/iso/linux/");
	await page.locator("#q").pressSequentially("deb");
	const live = page.locator("#live-results");
	// Only the well-formed items render: a, b, c, d and g (e and f are skipped).
	await expect(live.locator("li")).toHaveCount(5);
	await expect(live.locator("a[href]")).toHaveCount(1);
	await expect(live.locator("a[href]")).toHaveAttribute("href", "/ok/d");
	await expect(live.locator("li span.name")).toHaveCount(4);
	await expect(live.locator("li span.name").first()).toHaveText("/iso/a");
	await expect(live.locator("[href]")).toHaveCount(1);
	await expect(live.locator("[href]")).toHaveAttribute("href", "/ok/d");
});

test("a stale failed request never shows the error", async ({ page }) => {
	await page.clock.install({ time: new Date("2030-01-01T00:00:00Z") });
	let release: () => void = () => {};
	const gate = new Promise<void>((r) => {
		release = r;
	});
	let entered: () => void = () => {};
	const held = new Promise<void>((r) => {
		entered = r;
	});
	await page.route("**/-/api/search*", async (route) => {
		if (new URL(route.request().url()).searchParams.get("q") !== "de") {
			await route.continue();
			return;
		}
		entered();
		await gate;
		await route.fulfill({ contentType: "application/json", body: "not json" });
	});
	await page.goto("/iso/linux/");
	// Stop time: timers (the debounce) fire only through runFor below.
	await page.clock.pauseAt(new Date("2030-01-01T00:01:00Z"));
	// Record every text the page-level status region takes.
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
	await page.locator("#q").pressSequentially("de");
	await page.clock.runFor(200);
	await held;
	// The input moves on while the request for "de" is still in flight; the
	// debounce for "deb" cannot fire: the clock is paused and only runFor moves it.
	await page.locator("#q").pressSequentially("b");
	const failed = page.waitForResponse(
		(res) =>
			new URL(res.url()).searchParams.get("q") === "de" && res.status() === 200,
	);
	release();
	await failed;
	// Let the page's promise callbacks run (real tasks; timers are faked).
	await page.evaluate(
		() =>
			new Promise<void>((resolve) => {
				const ch = new MessageChannel();
				let n = 0;
				ch.port1.onmessage = () => {
					if (++n < 20) ch.port2.postMessage(0);
					else resolve();
				};
				ch.port2.postMessage(0);
			}),
	);
	await expect(page.locator("#live-results")).toHaveCount(0);
	await page.clock.runFor(200);
	await expect(page.locator("#live-results mark")).toHaveCount(1);
	const texts = await page.evaluate(
		() => (window as unknown as { __texts: string[] }).__texts,
	);
	expect(texts).not.toContain("This search is not valid.");
});
