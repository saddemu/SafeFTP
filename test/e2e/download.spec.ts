import { readFile } from "node:fs/promises";
import { expect, test } from "./fixtures";

const BIG = 3 * 1024 * 1024;
const OFFSET = 1048576;

// Index of the first byte that differs from the fixture (i % 251) starting at
// offset from, or -1 when the whole body matches.
function firstMismatch(body: Uint8Array, from: number): number {
	for (let i = 0; i < body.length; i++) {
		if (body[i] !== (from + i) % 251) return i;
	}
	return -1;
}

test("the download icon of hello.txt downloads hello.txt", async ({ page }) => {
	await page.goto("/iso/linux/");
	const icon = page.locator("tr", { hasText: "hello.txt" }).locator("a.dl");
	const [download] = await Promise.all([
		page.waitForEvent("download"),
		icon.click(),
	]);
	expect(download.suggestedFilename()).toBe("hello.txt");
	const path = await download.path();
	expect(await readFile(path, "utf8")).toBe("hello\n");
});

test("a Range request on big.bin gets 206 with the exact slice", async ({
	request,
}) => {
	const res = await request.get("/iso/linux/big.bin", {
		headers: { Range: `bytes=${OFFSET}-` },
	});
	expect(res.status()).toBe(206);
	expect(res.headers()["content-range"]).toBe(
		`bytes ${OFFSET}-${BIG - 1}/${BIG}`,
	);
	const body = new Uint8Array(await res.body());
	expect(body.length).toBe(BIG - OFFSET);
	expect(firstMismatch(body, OFFSET)).toBe(-1);
});

test("downloads are never compressed", async ({ request }) => {
	for (const path of ["/iso/linux/hello.txt", "/iso/linux/big.bin"]) {
		const res = await request.get(path, {
			headers: { "Accept-Encoding": "gzip, br" },
		});
		expect(res.status()).toBe(200);
		expect(res.headers()["content-encoding"]).toBeUndefined();
	}
});

test("an If-Range with the strong ETag resumes with 206", async ({
	request,
}) => {
	const first = await request.head("/iso/linux/big.bin");
	const etag = first.headers().etag ?? "";
	expect(etag).toMatch(/^"/);
	const res = await request.get("/iso/linux/big.bin", {
		headers: { Range: `bytes=${OFFSET}-`, "If-Range": etag },
	});
	expect(res.status()).toBe(206);
	expect(new Uint8Array(await res.body()).length).toBe(BIG - OFFSET);
});
