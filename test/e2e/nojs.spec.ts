import { readFile } from "node:fs/promises";
import { abs, expect, searchReady, test } from "./fixtures";

test.beforeEach(async ({ page }) => {
	await page.goto("/");
	// The project disables JavaScript: the "/" shortcut never runs.
	await page.keyboard.press("/");
	await expect(page.locator("#q")).not.toBeFocused();
});

test("navigation and pagination work without JavaScript", async ({ page }) => {
	await page.locator("a.name", { hasText: "iso/" }).click();
	await expect(page).toHaveURL(/\/iso\/$/);
	await page.locator("a.name", { hasText: "linux/" }).click();
	await expect(page).toHaveURL(/\/iso\/linux\/$/);
	await page.locator("a.name", { hasText: "many/" }).click();
	await expect(page.locator(".count")).toHaveText("501 items");
	await page.getByRole("link", { name: "Next" }).click();
	await expect(page).toHaveURL(/\/iso\/linux\/many\/\?page=2$/);
	await expect(page.locator("tbody tr")).toHaveCount(1);
	await page.getByRole("link", { name: "Previous" }).click();
	await expect(page).toHaveURL(/\/iso\/linux\/many\/(\?page=1)?$/);
	await expect(page.locator("tbody tr")).toHaveCount(500);
	await page.locator("h1.crumbs a", { hasText: "linux" }).click();
	await expect(page).toHaveURL(/\/iso\/linux\/$/);
});

test("the copy icon is a plain link to the absolute URL", async ({
	page,
	baseURL,
}) => {
	await page.goto("/iso/linux/");
	const url = abs(baseURL, "/iso/linux/hello.txt");
	const copy = page.locator("tr", { hasText: "hello.txt" }).locator("a.copy");
	await expect(copy).toHaveAttribute("href", url);
	await expect(copy).toHaveAccessibleName("Direct link to hello.txt");
	const [download] = await Promise.all([
		page.waitForEvent("download"),
		copy.click(),
	]);
	// The plain link goes to the file, which the server sends as an attachment.
	expect(download.url()).toBe(url);
	await expect(copy).not.toHaveClass(/copied/);
	await expect(page.locator("label.copy-fallback")).toHaveCount(0);
});

test("the download link works", async ({ page }) => {
	await page.goto("/iso/linux/");
	const dl = page.locator("tr", { hasText: "hello.txt" }).locator("a.dl");
	const [download] = await Promise.all([
		page.waitForEvent("download"),
		dl.click(),
	]);
	expect(download.suggestedFilename()).toBe("hello.txt");
	expect(await readFile(await download.path(), "utf8")).toBe("hello\n");
});

test("the search form is present with a submit button", async ({ page }) => {
	const form = page.getByRole("search");
	await expect(form).toHaveAttribute("action", "/-/search");
	await expect(form).toHaveAttribute("method", "get");
	await expect(
		form.getByRole("searchbox", { name: "Search files" }),
	).toHaveAttribute("name", "q");
	await expect(form.getByRole("button", { name: "Search" })).toHaveAttribute(
		"type",
		"submit",
	);
});

test("searching works without JavaScript", async ({ page, request }) => {
	await searchReady(request);
	await page.locator("#q").fill("deb");
	await page.locator("#q").press("Enter");
	await expect(page).toHaveURL(/\/-\/search\?q=deb$/);
	await expect(page.locator(".count")).toHaveText("1 result");
	await expect(page.locator(".table-wrap a.name mark")).toHaveText("deb");
	await expect(page.locator("#live-results")).toHaveCount(0);
});

test("the footer SHA256SUMS link is a plain link that downloads the sums", async ({
	page,
	request,
}) => {
	await expect
		.poll(
			async () => (await request.get("/-/sums/iso/linux/SHA256SUMS")).status(),
			{
				timeout: 30000,
			},
		)
		.toBe(200);
	await page.goto("/iso/linux/");
	const link = page.locator('footer a[href="/-/sums/iso/linux/SHA256SUMS"]');
	await expect(link).toHaveCount(1);
	const [download] = await Promise.all([
		page.waitForEvent("download"),
		link.click(),
	]);
	expect(download.suggestedFilename()).toBe("SHA256SUMS");
	expect(await readFile(await download.path(), "utf8")).toContain(
		"  hello.txt\n",
	);
});
