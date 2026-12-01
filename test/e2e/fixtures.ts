import {
	type BrowserContext,
	test as base,
	expect,
	type Locator,
} from "@playwright/test";

// Every test fails on any console error or uncaught page error. The one
// exception is the browser's "Failed to load resource" report for a top-level
// document that was itself an error page (a deliberate visit to a 404): a
// failing sub-resource still fails the test.
export const test = base.extend<{ failOnErrors: undefined }>({
	failOnErrors: [
		async ({ page }, use) => {
			const errors: string[] = [];
			const errorDocs = new Set<string>();
			page.on("response", (res) => {
				const req = res.request();
				if (
					res.status() >= 400 &&
					req.isNavigationRequest() &&
					req.frame() === page.mainFrame()
				) {
					errorDocs.add(res.url());
				}
			});
			page.on("console", (msg) => {
				if (msg.type() !== "error") return;
				if (
					msg.text().startsWith("Failed to load resource") &&
					errorDocs.has(msg.location().url)
				) {
					return;
				}
				errors.push(`console: ${msg.text()} (${msg.location().url})`);
			});
			page.on("pageerror", (err) => {
				errors.push(`pageerror: ${err.message}`);
			});
			await use(undefined);
			expect(errors).toEqual([]);
		},
		{ auto: true },
	],
});

export { expect };

// The site's Permissions-Policy denies clipboard-read, so the clipboard is read
// from a second, header-free secure-context page served by a route stub. The
// context needs the clipboard-read permission (chromium only).
export async function readClipboard(context: BrowserContext): Promise<string> {
	const reader = await context.newPage();
	try {
		await reader.route("http://localhost/reader", (route) =>
			route.fulfill({ contentType: "text/html", body: "<title>r</title>" }),
		);
		await reader.goto("http://localhost/reader");
		return await reader.evaluate(() => navigator.clipboard.readText());
	} finally {
		await reader.close();
	}
}

// Absolute URL of path on the server under test (honours PORT via baseURL).
export function abs(baseURL: string | undefined, path: string): string {
	if (!baseURL) throw new Error("baseURL is not configured");
	return new URL(path, baseURL).href;
}

// The copied state lasts 1.5 s. Prove it is not removed early (still present
// at ~1 s, checked only while the runner is not so slow that 1.5 s has nearly
// passed), then that it is gone within a generous bound.
export async function expectCopiedLifecycle(
	link: Locator,
	clickedAt: number,
): Promise<void> {
	const wait = 1000 - (Date.now() - clickedAt);
	if (wait > 0) await new Promise((r) => setTimeout(r, wait));
	if (Date.now() - clickedAt < 1400) {
		await expect(link).toHaveClass(/copied/, { timeout: 100 });
	}
	await expect(link).not.toHaveClass(/copied/, { timeout: 4000 });
}
