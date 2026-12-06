import { readdir, readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";

const root = resolve(".vitepress/dist");
const origin = "https://akingscote.github.io";
const base = "/straightjacket/";
const pages = (await readdir(root, { recursive: true })).filter((path) =>
  path.endsWith(".html"),
);
const failures = [];

for (const page of pages) {
  const html = await readFile(join(root, page), "utf8");
  for (const [, attribute] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    const url = new URL(
      attribute.replaceAll("&amp;", "&"),
      `${origin}${base}${page}`,
    );
    if (url.origin !== origin || !["http:", "https:"].includes(url.protocol))
      continue;
    if (!url.pathname.startsWith(base)) {
      failures.push(`${page}: outside project base: ${attribute}`);
      continue;
    }
    let path = resolve(
      root,
      decodeURIComponent(url.pathname.slice(base.length)),
    );
    if (path !== root && !path.startsWith(root + "/")) {
      failures.push(`${page}: outside build: ${attribute}`);
      continue;
    }
    if (url.pathname.endsWith("/")) path = join(path, "index.html");
    try {
      await stat(path);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      failures.push(`${page}: missing ${attribute}`);
      continue;
    }
    if (url.hash && path.endsWith(".html")) {
      const target = await readFile(path, "utf8");
      const anchor = decodeURIComponent(url.hash.slice(1));
      if (!target.includes(`id="${anchor}"`)) {
        failures.push(`${page}: missing anchor ${attribute}`);
      }
    }
  }
}

if (failures.length) {
  console.error(failures.join("\n"));
  process.exitCode = 1;
} else {
  console.log(
    `Checked local links, anchors and assets across ${pages.length} pages.`,
  );
}
