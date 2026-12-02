// Builds the fingerprinted frontend assets into web/dist (deterministic output).
import { lstatSync, realpathSync } from "node:fs";
import { mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { basename, dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { brotliCompress, constants, gzip } from "node:zlib";
import { build } from "esbuild";

const root = realpathSync(
	resolve(dirname(fileURLToPath(import.meta.url)), ".."),
);
const src = join(root, "web", "src");
const brotli = promisify(brotliCompress);
const gz = promisify(gzip);
const precompressed = new Set([".css", ".js", ".svg"]);

// Only wipe a build output: web/dist itself, or a path strictly under .cache/.
// Paths are compared by realpath of the deepest existing ancestor, and a
// symlinked outdir is refused, so a link cannot redirect the wipe elsewhere.
const requested = process.env.WEB_OUTDIR
	? resolve(process.env.WEB_OUTDIR)
	: join(root, "web", "dist");
const refuse = (why) => {
	console.error(`web build: refusing to wipe WEB_OUTDIR=${requested}: ${why}`);
	process.exit(1);
};
// lstat, not existsSync: a dangling symlink must count as present.
const present = (p) => lstatSync(p, { throwIfNoEntry: false }) !== undefined;
if (lstatSync(requested, { throwIfNoEntry: false })?.isSymbolicLink())
	refuse("it is a symlink");
// Resolve the deepest existing ancestor, then re-append the missing tail.
let existing = requested;
const tail = [];
while (!present(existing)) {
	tail.unshift(basename(existing));
	existing = dirname(existing);
}
let realExisting;
try {
	realExisting = realpathSync(existing);
} catch {
	refuse("its path cannot be resolved (dangling symlink?)");
}
const outdir = join(realExisting, ...tail);
const cache = join(root, ".cache");
if (outdir !== join(root, "web", "dist") && !outdir.startsWith(cache + sep))
	refuse("it must be web/dist or strictly under .cache/");
await mkdir(outdir, { recursive: true });

// Remove everything except .keep so stale hashed files never ship.
for (const name of await readdir(outdir)) {
	if (name !== ".keep")
		await rm(join(outdir, name), { recursive: true, force: true });
}

const result = await build({
	absWorkingDir: root,
	entryPoints: [
		{ in: join(src, "main.ts"), out: "app" },
		{ in: join(src, "app.css"), out: "app" },
		{ in: join(src, "favicon.svg"), out: "favicon" },
	],
	bundle: true,
	minify: true,
	format: "esm",
	target: ["es2022", "safari16"],
	entryNames: "[name].[hash]",
	assetNames: "[name].[hash]",
	loader: { ".woff2": "file", ".svg": "file" },
	metafile: true,
	legalComments: "none",
	outdir,
	logLevel: "warning",
});

const manifest = {};
for (const out of Object.keys(result.metafile.outputs).sort()) {
	const file = out.split("/").pop();
	// An svg entry under the file loader also yields a JS stub exporting its URL; only the svg ships.
	if (
		result.metafile.outputs[out].entryPoint?.endsWith("favicon.svg") &&
		extname(file) === ".js"
	) {
		await rm(join(outdir, file));
		continue;
	}
	const logical = file.replace(/\.[A-Z2-7]{8}(\.[a-z0-9]+)$/, "$1");
	if (logical === file) throw new Error(`output without fingerprint: ${file}`);
	if (logical in manifest)
		throw new Error(`duplicate logical name: ${logical}`);
	manifest[logical] = file;
	if (precompressed.has(extname(file))) {
		const body = await readFile(join(outdir, file));
		await writeFile(
			join(outdir, `${file}.br`),
			await brotli(body, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }),
		);
		// Node's gzip header carries no timestamp (mtime 0), so output is reproducible.
		await writeFile(join(outdir, `${file}.gz`), await gz(body, { level: 9 }));
	}
}
await writeFile(
	join(outdir, "manifest.json"),
	`${JSON.stringify(manifest, null, 2)}\n`,
);
