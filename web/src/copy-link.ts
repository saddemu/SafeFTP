// Copy-link enhancement. Without JavaScript the icon is a plain link to the file.
const COPIED_MS = 1500;
const FADE_MS = 160;
const SAY_MS = 50;

interface State {
	say?: number;
	hide?: number;
	remove?: number;
}

const states = new WeakMap<HTMLAnchorElement, State>();
// The link whose "copied" text the live region currently holds.
let announced: HTMLAnchorElement | null = null;

function reducedMotion(): boolean {
	return matchMedia("(prefers-reduced-motion: reduce)").matches;
}

// The visual tip sits inside the link but is hidden from assistive technology,
// so it never joins the link's accessible name; the "copied" announcement goes
// through this one page-level polite live region instead.
export function pageStatus(doc: Document): HTMLElement {
	const existing = doc.querySelector<HTMLElement>("body > div.vh[role=status]");
	if (existing) return existing;
	const status = doc.createElement("div");
	status.className = "vh";
	status.setAttribute("role", "status");
	doc.body.append(status);
	return status;
}

function showCopied(link: HTMLAnchorElement, status: HTMLElement): void {
	const state = states.get(link) ?? {};
	states.set(link, state);
	window.clearTimeout(state.say);
	window.clearTimeout(state.hide);
	window.clearTimeout(state.remove);

	let tip = link.querySelector<HTMLElement>(".tip");
	if (!tip) {
		tip = document.createElement("span");
		tip.className = "tip";
		tip.setAttribute("aria-hidden", "true");
		link.append(tip);
	}
	const label = link.dataset.labelCopied ?? "";
	tip.textContent = label;
	// A live region announces changes only: empty it first, then refill it a
	// moment later, so a repeated "copied" is announced again.
	status.textContent = "";
	state.say = window.setTimeout(() => {
		status.textContent = label;
	}, SAY_MS);
	announced = link;
	// Commit the hidden state so adding .copied transitions instead of snapping.
	void tip.offsetWidth;
	link.classList.add("copied");

	state.hide = window.setTimeout(() => {
		link.classList.remove("copied");
		if (announced === link) {
			status.textContent = "";
			announced = null;
		}
		state.remove = window.setTimeout(
			() => {
				link.querySelector(".tip")?.remove();
			},
			reducedMotion() ? 0 : FADE_MS,
		);
	}, COPIED_MS);
}

function showFallback(link: HTMLAnchorElement): void {
	let input = link.parentElement?.querySelector<HTMLInputElement>(
		"label.copy-fallback input",
	);
	if (!input) {
		const label = document.createElement("label");
		label.className = "copy-fallback";
		const text = document.createElement("span");
		text.textContent = link.dataset.labelFallback ?? "";
		input = document.createElement("input");
		input.readOnly = true;
		input.value = link.dataset.copy ?? link.href;
		label.append(text, input);
		link.after(label);
	}
	input.focus();
	input.select();
}

async function copy(
	link: HTMLAnchorElement,
	status: HTMLElement,
): Promise<void> {
	const value = link.dataset.copy ?? link.href;
	try {
		if (!navigator.clipboard?.writeText) throw new Error("no clipboard");
		await navigator.clipboard.writeText(value);
	} catch {
		showFallback(link);
		return;
	}
	showCopied(link, status);
}

// With JavaScript the link copies instead of navigating, so its accessible name
// says so. The <bdi> name child stays; only the leading text node is replaced.
function relabel(doc: Document): void {
	for (const link of doc.querySelectorAll<HTMLAnchorElement>(
		"a.icon.copy[data-label-copy]",
	)) {
		const vh = link.querySelector<HTMLElement>(".vh");
		const bdi = vh?.querySelector("bdi");
		if (!vh || !bdi) continue;
		for (const node of Array.from(vh.childNodes)) {
			if (node.nodeType === Node.TEXT_NODE) node.remove();
		}
		vh.insertBefore(
			doc.createTextNode(`${link.dataset.labelCopy ?? ""} `),
			bdi,
		);
	}
}

export function initCopyLinks(doc: Document): void {
	relabel(doc);
	const status = pageStatus(doc);
	doc.addEventListener("click", (event) => {
		if (
			event.button !== 0 ||
			event.ctrlKey ||
			event.metaKey ||
			event.shiftKey ||
			event.altKey
		)
			return;
		const target = event.target;
		if (!(target instanceof Element)) return;
		const link = target.closest<HTMLAnchorElement>("a.icon.copy[data-copy]");
		if (!link) return;
		event.preventDefault();
		void copy(link, status);
	});
}
