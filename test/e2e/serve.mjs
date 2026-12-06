// Starts bin/safeftp against a throwaway fixture tree for the e2e and Lighthouse runs.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const port = process.env.PORT ?? "5899";
const tree = mkdtempSync(join(tmpdir(), "safeftp-e2e-"));

const linux = join(tree, "iso", "linux");
const films = join(tree, "media", "films");
mkdirSync(join(linux, "sub"), { recursive: true });
mkdirSync(join(linux, "many"), { recursive: true });
mkdirSync(films, { recursive: true });

writeFileSync(join(linux, "hello.txt"), "hello\n");
writeFileSync(join(linux, "debian.txt"), "debian\n");
const big = Buffer.alloc(3 * 1024 * 1024);
for (let i = 0; i < big.length; i++) big[i] = i % 251;
writeFileSync(join(linux, "big.bin"), big);
for (let i = 0; i <= 500; i++) {
	writeFileSync(join(linux, "many", `f${String(i).padStart(3, "0")}.txt`), "");
}

writeFileSync(join(films, `${"a".repeat(251)}.txt`), "long\n");
writeFileSync(join(films, "‮evil.txt"), "bidi\n");
// L-02: an executable whose RLO would display it as "invoiceexe.pdf".
writeFileSync(join(films, "invoice\u202efdp.exe"), "spoof\n");
writeFileSync(join(films, 'a"b<script>.txt'), "quote\n");
writeFileSync(join(films, "x->y.txt"), "arrow\n");

const config = join(tree, "config.yaml");
writeFileSync(
	config,
	[
		'site_name: "SafeFTP E2E"',
		`listen: 127.0.0.1:${port}`,
		`base_url: http://127.0.0.1:${port}`,
		"allow_insecure_base_url: true",
		"timezone: Europe/Rome",
		"language: auto",
		`cache_dir: ${JSON.stringify(join(tree, "cache"))}`,
		"limits:",
		"  html_rps: 1000",
		"  html_burst: 1000",
		"sections:",
		"  - name: iso",
		"    sources:",
		"      - name: linux",
		`        path: ${JSON.stringify(join(tree, "iso", "linux"))}`,
		"  - name: media",
		"    sources:",
		"      - name: films",
		`        path: ${JSON.stringify(films)}`,
		"",
	].join("\n"),
);

let cleaned = false;
function cleanup() {
	if (cleaned) return;
	cleaned = true;
	rmSync(tree, { recursive: true, force: true });
}
// Registered before the wait below so a signal during it still removes the tree.
let child;
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
	process.on(sig, () => {
		if (child) {
			child.kill(sig);
		} else {
			cleanup();
			process.exit(1);
		}
	});
}

// The hasher does not cache a file whose mtime or ctime is within 2 s of the
// start of its hash (racy-clean guard) and retries it only on the next rescan,
// so let the fixture age past that window before the server starts.
await new Promise((done) => setTimeout(done, 2500));

child = spawn(join(root, "bin", "safeftp"), ["serve", "-config", config], {
	stdio: ["ignore", "ignore", "pipe"],
});

// Keep the server's log (stderr) out of the test output; show its tail only on failure.
const maxLog = 64 * 1024;
let log = "";
child.stderr.on("data", (chunk) => {
	log = (log + chunk).slice(-maxLog);
});

child.on("exit", (code, signal) => {
	cleanup();
	// A crash or failed start shows the log; a stop by signal (the normal
	// shutdown at the end of a run) does not.
	if (code !== 0 && !signal) process.stderr.write(log);
	process.exit(code ?? (signal ? 1 : 0));
});
// Announce readiness once the health check answers and the first search index
// is built (same condition as searchReady in fixtures.ts): Lighthouse CI waits
// for this line on stdout (Playwright polls the health URL itself).
const searchUrl = `http://127.0.0.1:${port}/-/api/search?q=aa`;
async function searchIsReady() {
	try {
		const res = await fetch(searchUrl);
		return res.ok && (await res.json()).ready === true;
	} catch {
		return false;
	}
}
const health = `http://127.0.0.1:${port}/-/healthz`;
// Playwright's webServer timeout hides the server's stderr, so when the
// process is still running but not healthy after this long, print its log tail.
const unhealthyMs = Number(process.env.E2E_UNHEALTHY_MS ?? 10000);
async function announceReady() {
	const started = Date.now();
	let warned = false;
	for (let i = 0; i < 300 && !cleaned; i++) {
		try {
			const res = await fetch(health);
			if (res.ok && (await searchIsReady())) {
				process.stdout.write(`ready ${health}\n`);
				return;
			}
		} catch {
			// not listening yet
		}
		if (!warned && Date.now() - started >= unhealthyMs) {
			warned = true;
			process.stderr.write(
				`serve.mjs: safeftp is running but not healthy after ${unhealthyMs} ms; log tail:\n${log}\n`,
			);
		}
		await new Promise((r) => setTimeout(r, 100));
	}
}
void announceReady();

child.on("error", (err) => {
	console.error(`failed to start safeftp: ${err.message}`);
	cleanup();
	process.exit(1);
});
