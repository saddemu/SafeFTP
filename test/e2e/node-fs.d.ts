// The project has no @types/node (tsc's default `types` is empty); this types
// the single Node API the specs use, to read a finished download.
declare module "node:fs/promises" {
	export function readFile(path: string, encoding: "utf8"): Promise<string>;
}
