// Belt and braces next to the ESLint rule: fail if any source file mentions raw-HTML sinks.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const banned = ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"];
const hits = [];
const walk = (dir) => {
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(ts|tsx)$/.test(f) && !/\.test\.tsx?$/.test(f)) {
      const src = readFileSync(p, "utf8");
      for (const b of banned) if (src.includes(b)) hits.push(`${p}: ${b}`);
    }
  }
};
walk("src");
if (hits.length) {
  console.error("Raw HTML sinks found:\n" + hits.join("\n"));
  process.exit(1);
}
console.log("no raw HTML sinks in src/");
