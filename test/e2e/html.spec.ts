import { HtmlValidate } from "html-validate";
import { expect, searchReady, test } from "./fixtures";

const validator = new HtmlValidate({
	root: true,
	extends: ["html-validate:recommended"],
	rules: { "no-inline-style": "error" },
});

const PAGES: [string, number][] = [
	["/", 200],
	["/iso/linux/", 200],
	["/iso/linux/many/?page=2", 200],
	["/media/films/", 200],
	["/no/such/page", 404],
];

for (const lang of ["en", "it"]) {
	for (const [path, status] of PAGES) {
		test(`html-validate: ${path} (${lang})`, async ({ request }) => {
			const res = await request.get(path, {
				headers: { "Accept-Language": lang },
			});
			expect(res.status()).toBe(status);
			const html = await res.text();
			expect(html).toContain(`<html lang="${lang}">`);
			const report = await validator.validateString(html, path);
			const messages = report.results.flatMap((r) =>
				r.messages.map((m) => `${m.line}:${m.column} ${m.ruleId} ${m.message}`),
			);
			expect(messages).toEqual([]);
			expect(report.errorCount).toBe(0);
		});
	}
}

for (const lang of ["en", "it"]) {
	for (const path of ["/-/search?q=deb", "/-/search?q=zzqq", "/-/search?q=a"]) {
		test(`html-validate: ${path} (${lang})`, async ({ request }) => {
			await searchReady(request);
			const res = await request.get(path, {
				headers: { "Accept-Language": lang },
			});
			expect(res.status()).toBe(200);
			const html = await res.text();
			expect(html).toContain(`<html lang="${lang}">`);
			if (path.endsWith("deb")) expect(html).toContain("<mark>deb</mark>");
			const report = await validator.validateString(html, path);
			const messages = report.results.flatMap((r) =>
				r.messages.map((m) => `${m.line}:${m.column} ${m.ruleId} ${m.message}`),
			);
			expect(messages).toEqual([]);
			expect(report.errorCount).toBe(0);
		});
	}
}
