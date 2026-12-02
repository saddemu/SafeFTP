import { HtmlValidate } from "html-validate";
import { expect, expectNoAxeViolations, test } from "./fixtures";

const SUMS = "/-/sums/iso/linux/SHA256SUMS";
const BIG = 3 * 1024 * 1024;
const HALF = 1048576;

// The fixture's big.bin: byte i is i % 251 (see serve.mjs).
function bigBytes(): Uint8Array<ArrayBuffer> {
	const b = new Uint8Array(BIG);
	for (let i = 0; i < b.length; i++) b[i] = i % 251;
	return b;
}

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
	return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

function hex(b: Uint8Array): string {
	return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function base64(b: Uint8Array): string {
	return btoa(String.fromCharCode(...b));
}

const bigSha = await sha256(bigBytes());

// Polls (never sleeps) until the background hasher has finished the directory
// and SHA256SUMS stops answering 503.
async function sumsReady(
	request: import("@playwright/test").APIRequestContext,
): Promise<string> {
	await expect
		.poll(async () => (await request.get(SUMS)).status(), { timeout: 30000 })
		.toBe(200);
	return await (await request.get(SUMS)).text();
}

test("SHA256SUMS matches the file, and a resumed download verifies", async ({
	request,
}) => {
	const sums = await sumsReady(request);
	const line = sums.split("\n").find((l) => l.endsWith("  big.bin"));
	expect(line).toBe(`${hex(bigSha)}  big.bin`);

	// An interrupted download resumed with Range: two halves, concatenated.
	const a = await request.get("/iso/linux/big.bin", {
		headers: { Range: `bytes=0-${HALF - 1}` },
	});
	const b = await request.get("/iso/linux/big.bin", {
		headers: { Range: `bytes=${HALF}-` },
	});
	expect(a.status()).toBe(206);
	expect(b.status()).toBe(206);
	const whole: Uint8Array<ArrayBuffer> = new Uint8Array(BIG);
	whole.set(new Uint8Array(await a.body()), 0);
	whole.set(new Uint8Array(await b.body()), HALF);
	expect(whole.length).toBe(BIG);
	expect(hex(await sha256(whole))).toBe(line?.split("  ")[0]);
});

test("a HEAD on big.bin carries Repr-Digest equal to the hash", async ({
	request,
}) => {
	await sumsReady(request);
	const res = await request.head("/iso/linux/big.bin");
	expect(res.status()).toBe(200);
	expect(res.headers()["repr-digest"]).toBe(`sha-256=:${base64(bigSha)}:`);
});

test("the listing footer links to SHA256SUMS; axe and html-validate are clean", async ({
	page,
	request,
}) => {
	await sumsReady(request);
	const res = await page.goto("/iso/linux/");
	expect(res?.status()).toBe(200);
	await expect(page.locator(`footer a[href="${SUMS}"]`)).toHaveCount(1);
	await expectNoAxeViolations(page);

	const html = await (await request.get("/iso/linux/")).text();
	const validator = new HtmlValidate({
		root: true,
		extends: ["html-validate:recommended"],
		rules: { "no-inline-style": "error" },
	});
	const report = await validator.validateString(html, "/iso/linux/");
	expect(
		report.results.flatMap((r) => r.messages.map((m) => m.message)),
	).toEqual([]);
});
