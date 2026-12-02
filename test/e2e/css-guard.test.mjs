// Guards web/src/app.css: motion must be gated and limited to transform and
// opacity, and the design tokens must keep their exact values.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const file = process.env.CSS_GUARD_FILE ?? "web/src/app.css";

// Removes /* ... */ comments but leaves quoted strings (which may contain
// "/*") untouched.
export function stripComments(text) {
	let out = "";
	let quote = "";
	for (let i = 0; i < text.length; i++) {
		const ch = text[i];
		if (quote) {
			out += ch;
			if (ch === "\\" && i + 1 < text.length) out += text[++i];
			else if (ch === quote) quote = "";
		} else if (ch === '"' || ch === "'") {
			quote = ch;
			out += ch;
		} else if (ch === "/" && text[i + 1] === "*") {
			const end = text.indexOf("*/", i + 2);
			if (end < 0) break;
			i = end + 1;
		} else {
			out += ch;
		}
	}
	return out;
}

const css = stripComments(readFileSync(file, "utf8"));

const GATE = /^@media\s*\(\s*prefers-reduced-motion\s*:\s*no-preference\s*\)$/;

// Splits the stylesheet into declarations, each with the chain of enclosing
// block preludes (selectors and at-rules).
function scan(text) {
	const decls = [];
	const blocks = [];
	const stack = [];
	let buf = "";
	let quote = "";
	let paren = 0;
	const flush = () => {
		const d = buf.trim();
		buf = "";
		if (d.includes(":")) {
			const i = d.indexOf(":");
			decls.push({
				prop: d.slice(0, i).trim().toLowerCase(),
				value: d.slice(i + 1).trim(),
				chain: [...stack],
			});
		}
	};
	for (const ch of text) {
		if (quote) {
			buf += ch;
			if (ch === quote) quote = "";
			continue;
		}
		if (ch === '"' || ch === "'") {
			quote = ch;
			buf += ch;
		} else if (ch === "(") {
			paren++;
			buf += ch;
		} else if (ch === ")") {
			paren--;
			buf += ch;
		} else if (ch === "{" && paren === 0) {
			const prelude = buf.trim().replace(/\s+/g, " ");
			blocks.push({ prelude, chain: [...stack] });
			stack.push(prelude);
			buf = "";
		} else if (ch === ";" && paren === 0) {
			flush();
		} else if (ch === "}" && paren === 0) {
			flush();
			stack.pop();
		} else {
			buf += ch;
		}
	}
	return { decls, blocks };
}

const { decls, blocks } = scan(css);
const gated = (chain) => chain.some((p) => GATE.test(p));
const MOTION = /^(transition|animation)(-[a-z-]+)?$/;
const ALLOWED = new Set(["opacity", "transform"]);

test("transition/animation only inside prefers-reduced-motion: no-preference", () => {
	const motion = decls.filter((d) => MOTION.test(d.prop));
	assert.ok(motion.length > 0, "expected the stylesheet to declare motion");
	for (const d of motion) {
		assert.ok(
			gated(d.chain),
			`ungated ${d.prop}: ${d.value} in ${d.chain.join(" > ")}`,
		);
	}
	for (const b of blocks.filter((x) =>
		/^@(keyframes|view-transition)/.test(x.prelude),
	)) {
		assert.ok(gated(b.chain), `ungated ${b.prelude}`);
	}
	assert.ok(
		blocks.some((b) => b.prelude === "@view-transition" && gated(b.chain)),
		"@view-transition must exist inside the gate",
	);
	const vt = decls.find((d) => d.chain.at(-1) === "@view-transition");
	assert.equal(vt?.prop, "navigation");
	assert.equal(vt?.value, "auto");
});

test("only opacity and transform are animated", () => {
	for (const d of decls.filter((x) => MOTION.test(x.prop))) {
		if (d.prop !== "transition" && d.prop !== "transition-property") continue;
		const props =
			d.prop === "transition"
				? splitTop(d.value).map((part) => part.trim().split(/\s+/)[0])
				: splitTop(d.value).map((p) => p.trim());
		for (const p of props) {
			assert.ok(ALLOWED.has(p), `${d.prop} animates "${p}" (${d.value})`);
		}
	}
	for (const d of decls.filter((x) =>
		x.chain.some((p) => p.startsWith("@keyframes")),
	)) {
		assert.ok(ALLOWED.has(d.prop), `keyframes animate "${d.prop}"`);
	}
});

function splitTop(value) {
	const out = [];
	let depth = 0;
	let cur = "";
	for (const ch of value) {
		if (ch === "(") depth++;
		if (ch === ")") depth--;
		if (ch === "," && depth === 0) {
			out.push(cur);
			cur = "";
		} else cur += ch;
	}
	out.push(cur);
	return out;
}

test("durations stay within 120-200ms ease-out", () => {
	for (const d of decls.filter(
		(x) => x.prop === "transition" || x.prop === "animation",
	)) {
		for (const part of splitTop(d.value)) {
			const m = part.match(/(\d+)ms/);
			assert.ok(m, `no ms duration in "${part}"`);
			assert.ok(
				Number(m[1]) >= 120 && Number(m[1]) <= 200,
				`duration ${m[1]}ms out of range`,
			);
			assert.match(part, /ease-out/);
		}
	}
});

const ms = (value) => {
	const m = value.trim().match(/^(\d+(?:\.\d+)?)(ms|s)$/);
	assert.ok(m, `not a time value: "${value}"`);
	return Number(m[1]) * (m[2] === "s" ? 1000 : 1);
};

test("duration and timing longhands obey the same limits", () => {
	const longhands = decls.filter((d) =>
		/^(transition|animation)-(duration|timing-function)$/.test(d.prop),
	);
	for (const d of longhands) {
		for (const part of splitTop(d.value)) {
			if (d.prop.endsWith("duration")) {
				const t = ms(part);
				assert.ok(t >= 120 && t <= 200, `${d.prop} ${part} out of range`);
			} else {
				assert.equal(part.trim(), "ease-out", `${d.prop} must be ease-out`);
			}
		}
	}
});

test("animation and transition delays stay in 0-120ms inside the gate", () => {
	const delays = decls.filter((d) =>
		/^(transition|animation)-delay$/.test(d.prop),
	);
	assert.ok(delays.length > 0, "expected the stagger delays");
	for (const d of delays) {
		assert.ok(gated(d.chain), `ungated ${d.prop}: ${d.value}`);
		for (const part of splitTop(d.value)) {
			const t = ms(part);
			assert.ok(t >= 0 && t <= 120, `${d.prop} ${part} out of 0-120ms`);
		}
	}
});

test("comments are stripped without touching strings", () => {
	assert.equal(stripComments("a /* x */ b"), "a  b");
	assert.equal(
		stripComments('a{content:"/* keep */"}/* x */'),
		'a{content:"/* keep */"}',
	);
	assert.equal(
		stripComments("a{content:'\\'/*k*/'}/**/"),
		"a{content:'\\'/*k*/'}",
	);
	assert.equal(stripComments("a /* unterminated"), "a ");
});

const TOKENS = {
	"--bg": "#FAFAF7",
	"--fg": "#111111",
	"--muted": "#666666",
	"--accent": "#C2410C",
	"--rule": "#111111",
	"--row-rule": "#E4E2DA",
	"--row-hover": "#F1EFE8",
};

test("design tokens have the exact values", () => {
	const root = new Map(
		decls
			.filter(
				(d) =>
					d.chain.length === 1 &&
					d.chain[0] === ":root" &&
					d.prop.startsWith("--"),
			)
			.map((d) => [d.prop, d.value]),
	);
	for (const [name, want] of Object.entries(TOKENS)) {
		assert.equal(root.get(name)?.toUpperCase(), want, `${name}`);
	}
});

test("layout constants", () => {
	const get = (sel, prop) =>
		decls.find(
			(d) => d.chain.length === 1 && d.chain[0] === sel && d.prop === prop,
		)?.value;
	assert.equal(get("body", "font-size"), "14px");
	assert.equal(get("body", "font-variant-ligatures"), "none");
	assert.match(
		get("body", "font-family") ?? "",
		/^"JetBrains Mono", "JBM Fallback", ui-monospace, monospace$/,
	);
	assert.equal(get("body", "max-width"), "960px");
	assert.equal(get("a.icon", "width"), "44px");
	assert.equal(get("a.icon", "height"), "44px");
});

test("tokens are declared only in the single top-level :root block", () => {
	const names = new Set(Object.keys(TOKENS));
	const decl = decls.filter((d) => names.has(d.prop));
	for (const d of decl) {
		assert.deepEqual(
			d.chain,
			[":root"],
			`${d.prop} declared in ${d.chain.join(" > ") || "top level"}`,
		);
	}
	assert.equal(
		blocks.filter((b) => b.prelude === ":root").length,
		1,
		"exactly one :root block",
	);
	for (const n of names) {
		assert.equal(
			decl.filter((d) => d.prop === n).length,
			1,
			`${n} declared once`,
		);
	}
});

test("icon strokes keep 2px at 18px via non-scaling-stroke", () => {
	const d = decls.find(
		(x) =>
			x.prop === "vector-effect" &&
			x.value === "non-scaling-stroke" &&
			x.chain.length === 1 &&
			/^a\.icon svg( \*|\s*[>]\s*\*| path)/.test(x.chain[0]),
	);
	assert.ok(d, "a.icon svg children need vector-effect: non-scaling-stroke");
	const sw = decls.find(
		(x) => x.chain[0] === "a.icon svg" && x.prop === "stroke-width",
	);
	assert.equal(sw?.value, "2px");
	// No other rule may override the stroke width of anything inside a.icon.
	for (const d of decls.filter((x) => x.prop === "stroke-width")) {
		const selectors = (d.chain.at(-1) ?? "").split(",").map((x) => x.trim());
		if (
			selectors.some(
				(x) => /^a\.icon\b.*\s/.test(x) || /a\.icon\s*[>+~]/.test(x),
			)
		) {
			assert.equal(
				d.value,
				"2px",
				`stroke-width ${d.value} in ${d.chain.join(" > ")}`,
			);
		}
	}
});

test("every h1 uses the 22px/500 heading style (error pages too)", () => {
	const get = (prop) =>
		decls.find(
			(d) => d.chain.length === 1 && d.chain[0] === "h1" && d.prop === prop,
		)?.value;
	assert.equal(get("font-size"), "22px");
	assert.equal(get("font-weight"), "500");
});

test("section links keep a 24x24 target (WCAG 2.5.8)", () => {
	const get = (prop) =>
		decls.find(
			(d) =>
				d.chain.length === 1 &&
				d.chain[0] === "nav.sections a" &&
				d.prop === prop,
		)?.value;
	assert.equal(get("min-height"), "24px");
	assert.equal(get("min-width"), "24px");
	assert.equal(get("display"), "inline-flex");
});
