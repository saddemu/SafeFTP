import {
	abs,
	expect,
	expectCopiedLifecycle,
	readClipboard,
	test,
} from "./fixtures";

test.describe("slash shortcut", () => {
	test("/ focuses the search box and is typeable inside it", async ({
		page,
	}) => {
		await page.goto("/iso/linux/");
		await page.keyboard.press("/");
		await expect(page.locator("#q")).toBeFocused();
		await expect(page.locator("#q")).toHaveValue("");
		await page.keyboard.type("a/b");
		await expect(page.locator("#q")).toHaveValue("a/b");
	});
});

test.describe("copy link", () => {
	test("copies, shows state and tip, then resets", async ({
		page,
		context,
		browserName,
		baseURL,
	}) => {
		if (browserName === "chromium") {
			await context.grantPermissions(["clipboard-read", "clipboard-write"]);
		}
		await page.goto("/iso/linux/");
		const link = page.locator("tr", { hasText: "hello.txt" }).locator("a.copy");
		await link.click();
		const clickedAt = Date.now();
		await expect(link).toHaveClass(/copied/);
		await expect(link.locator(".tip")).toHaveText("copied");
		await expect(link.locator(".tip")).toHaveCount(1);
		if (browserName === "chromium") {
			expect(await readClipboard(context)).toBe(
				abs(baseURL, "/iso/linux/hello.txt"),
			);
			await page.bringToFront();
		}
		await expectCopiedLifecycle(link, clickedAt);
		await expect(link.locator(".tip")).toHaveCount(0);
		await expect(page).toHaveURL(/\/iso\/linux\/$/);
	});
});
