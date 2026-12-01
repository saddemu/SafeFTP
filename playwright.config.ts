import { defineConfig, devices } from "@playwright/test";

// No @types/node in this project: type the one Node global this file reads.
declare const process: { env: Record<string, string | undefined> };

const port = Number(process.env.PORT ?? 5899);

export default defineConfig({
	testDir: "test/e2e",
	testMatch: "**/*.spec.ts",
	forbidOnly: !!process.env.CI,
	retries: 0,
	reporter: "list",
	use: { baseURL: `http://127.0.0.1:${port}` },
	webServer: {
		command: "node test/e2e/serve.mjs",
		url: `http://127.0.0.1:${port}/-/healthz`,
		reuseExistingServer: false,
		env: { PORT: String(port) },
		// SIGTERM (not the default SIGKILL) lets serve.mjs stop safeftp and
		// remove its fixture tree.
		gracefulShutdown: { signal: "SIGTERM", timeout: 5000 },
	},
	projects: [
		{
			name: "chromium",
			testIgnore: "**/nojs.spec.ts",
			use: { ...devices["Desktop Chrome"] },
		},
		{
			name: "webkit",
			testIgnore: "**/nojs.spec.ts",
			use: { ...devices["Desktop Safari"] },
		},
		{
			name: "chromium-nojs",
			testMatch: "**/nojs.spec.ts",
			use: { ...devices["Desktop Chrome"], javaScriptEnabled: false },
		},
	],
});
