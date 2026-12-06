// Optional live search on #q. Without JavaScript the form submits to the
// server-rendered /-/search page, which stays the canonical result; Enter does
// the same with JavaScript on (the submit is never intercepted).
import { showBidi } from "./bidi";
import { pageStatus } from "./copy-link";
import { sentQuery, stillWhatWasSent } from "./query";

const DEBOUNCE_MS = 150;
const MIN_RUNES = 2;

interface Segment {
	text: string;
	hit: boolean;
}
interface Item {
	name: string;
	path: string;
	href: string;
	segments: Segment[];
}
interface Group {
	section: string;
	items: Item[];
}
interface Response {
	q: string;
	total: number;
	message: string;
	groups: Group[];
}

function runes(value: string): number {
	return Array.from(value.trim()).length;
}

function record(v: unknown): Record<string, unknown> | null {
	return typeof v === "object" && v !== null
		? (v as Record<string, unknown>)
		: null;
}

// A link target is used only when it is a same-origin absolute path: one
// slash, then neither a slash nor a backslash (browsers read "/\host" as
// "//host"), and no control characters (the URL parser drops tabs and
// newlines, so "/<tab>/host" would become "//host").
function safeHref(href: string): boolean {
	if (!href.startsWith("/") || href[1] === "/" || href[1] === "\\") {
		return false;
	}
	for (const ch of href) {
		const code = ch.codePointAt(0) ?? 0;
		if (code < 0x20 || code === 0x7f) return false;
	}
	return true;
}

function toSegments(v: unknown): Segment[] | null {
	if (!Array.isArray(v)) return null;
	const out: Segment[] = [];
	for (const s of v) {
		const r = record(s);
		if (!r || typeof r.text !== "string" || typeof r.hit !== "boolean") {
			return null;
		}
		out.push({ text: r.text, hit: r.hit });
	}
	return out;
}

// Malformed items are skipped rather than rendered.
function toItem(v: unknown): Item | null {
	const r = record(v);
	if (!r) return null;
	const segments = toSegments(r.segments);
	if (
		typeof r.name !== "string" ||
		typeof r.path !== "string" ||
		typeof r.href !== "string" ||
		!segments
	) {
		return null;
	}
	return {
		name: r.name,
		path: r.path,
		href: safeHref(r.href) ? r.href : "",
		segments,
	};
}

function toGroup(v: unknown): Group | null {
	const r = record(v);
	if (!r || typeof r.section !== "string" || !Array.isArray(r.items)) {
		return null;
	}
	const items: Item[] = [];
	for (const raw of r.items) {
		const item = toItem(raw);
		if (item) items.push(item);
	}
	return { section: r.section, items };
}

function toResponse(v: unknown): Response | null {
	const r = record(v);
	if (
		!r ||
		typeof r.q !== "string" ||
		typeof r.total !== "number" ||
		!Number.isFinite(r.total) ||
		typeof r.message !== "string" ||
		!Array.isArray(r.groups)
	) {
		return null;
	}
	const groups: Group[] = [];
	for (const raw of r.groups) {
		const group = toGroup(raw);
		if (group) groups.push(group);
	}
	return { q: r.q, total: r.total, message: r.message, groups };
}

export function initLiveSearch(doc: Document): void {
	const form = doc.querySelector<HTMLFormElement>("form.search");
	const input = doc.getElementById("q");
	const main = doc.getElementById("main");
	if (!form || !(input instanceof HTMLInputElement) || !main) return;
	const box: HTMLInputElement = input;
	const status = pageStatus(doc);

	let timer = 0;
	let controller: AbortController | null = null;
	let results: HTMLElement | null = null;
	// Only what this script hid is unhidden again.
	let hidden: HTMLElement[] = [];

	function clear(): void {
		window.clearTimeout(timer);
		controller?.abort();
		controller = null;
		if (!results) return;
		results.remove();
		results = null;
		for (const el of hidden) el.hidden = false;
		hidden = [];
		status.textContent = "";
	}

	function show(section: HTMLElement): void {
		if (!results) {
			for (const el of Array.from(main?.children ?? [])) {
				if (el instanceof HTMLElement && !el.hidden) {
					el.hidden = true;
					hidden.push(el);
				}
			}
		} else {
			results.remove();
		}
		results = section;
		// Inside <main>, so the skip link and landmarks still hold.
		main?.prepend(section);
	}

	function countText(total: number): string {
		const label =
			(total === 1 ? form?.dataset.labelOne : form?.dataset.labelOther) ?? "";
		return label.replace("{0}", String(total));
	}

	function render(data: Response): void {
		const section = doc.createElement("section");
		section.id = "live-results";
		section.setAttribute("aria-labelledby", "live-count");
		const count = doc.createElement("p");
		count.id = "live-count";
		count.className = "count";
		const text = data.groups.length > 0 ? countText(data.total) : data.message;
		count.textContent = text;
		section.append(count);
		let delay = 0;
		for (const [i, group] of data.groups.entries()) {
			const h2 = doc.createElement("h2");
			h2.id = `live-sec-${i}`;
			h2.textContent = group.section;
			const list = doc.createElement("ul");
			list.className = "live-list";
			list.setAttribute("aria-labelledby", h2.id);
			for (const item of group.items) {
				const li = doc.createElement("li");
				li.className = `n${Math.min(delay, 7)}`;
				delay++;
				// An item without a safe href is shown as plain text.
				const a = doc.createElement(item.href ? "a" : "span");
				a.className = "name";
				if (item.href) a.setAttribute("href", item.href);
				// Displayed text shows bidi controls (showBidi); the href keeps them.
				a.setAttribute("title", showBidi(item.path));
				const bdi = doc.createElement("bdi");
				const dir = doc.createElement("span");
				dir.className = "dir";
				const slash = item.path.length - item.name.length;
				dir.textContent = showBidi(item.path.slice(0, Math.max(slash, 0)));
				bdi.append(dir);
				for (const seg of item.segments) {
					if (seg.hit) {
						const mark = doc.createElement("mark");
						mark.textContent = showBidi(seg.text);
						bdi.append(mark);
					} else {
						bdi.append(doc.createTextNode(showBidi(seg.text)));
					}
				}
				a.append(bdi);
				li.append(a);
				list.append(li);
			}
			section.append(h2, list);
		}
		show(section);
		status.textContent = text;
	}

	// True while mine is the latest request and the value it sent is still what
	// the box holds.
	function current(mine: AbortController, sent: string): boolean {
		return (
			!mine.signal.aborted &&
			controller === mine &&
			stillWhatWasSent(sent, box.value)
		);
	}

	async function run(value: string): Promise<void> {
		const mine = new AbortController();
		controller?.abort();
		controller = mine;
		try {
			const res = await fetch(`/-/api/search?q=${encodeURIComponent(value)}`, {
				signal: mine.signal,
				headers: { Accept: "application/json" },
			});
			if (!res.ok) throw new Error("search failed");
			const data = toResponse(await res.json());
			if (!data) throw new Error("bad response");
			// The echoed data.q is the server's trimmed form; compare what was sent.
			if (!current(mine, value)) return;
			render(data);
		} catch (err) {
			if (err instanceof DOMException && err.name === "AbortError") return;
			// Same rule as for a success: only the latest request for what
			// the box holds now may show anything.
			if (!current(mine, value)) return;
			render({
				q: value,
				total: 0,
				message: form?.dataset.labelError ?? "",
				groups: [],
			});
		}
	}

	input.addEventListener("input", () => {
		window.clearTimeout(timer);
		const value = input.value;
		if (runes(value) < MIN_RUNES) {
			clear();
			return;
		}
		timer = window.setTimeout(() => {
			void run(sentQuery(value));
		}, DEBOUNCE_MS);
	});

	input.addEventListener("keydown", (event) => {
		if (event.key === "Escape" && !event.isComposing) clear();
	});
}
