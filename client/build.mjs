import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

const rootDir = resolve(import.meta.dir, "..");
const clientDir = resolve(import.meta.dir);
const outDir = resolve(clientDir, "dist");
const assetsDir = join(outDir, "assets");
const pages = process.argv.includes("--pages");

rmSync(outDir, { recursive: true, force: true });
mkdirSync(assetsDir, { recursive: true });

const result = await Bun.build({
  entrypoints: [join(clientDir, "src/main.tsx")],
  outdir: assetsDir,
  target: "browser",
  format: "esm",
  minify: true,
  // Code-split the React.lazy views into their own chunks.
  splitting: true,
  // Sourcemaps are dropped, consistently: previously "linked" maps were
  // built into client/dist but skipped by the --pages sync, leaving a
  // dangling sourceMappingURL that 404'd on the published site.
  sourcemap: "none",
  naming: "[name]-[hash].[ext]",
  define: {
    "process.env.NODE_ENV": JSON.stringify("production"),
  },
});

if (!result.success) {
  for (const log of result.logs) console.error(log);
  process.exit(1);
}

// With splitting there are several .js outputs; the entry chunk is main-*.
let jsFile = "";
let cssFile = "";
for (const out of result.outputs) {
  const name = basename(out.path);
  if (/^main-.*\.js$/.test(name)) jsFile = `./assets/${name}`;
  if (/^main-.*\.css$/.test(name)) cssFile = `./assets/${name}`;
}

if (!jsFile) {
  console.error("Build produced no main JS bundle.");
  process.exit(1);
}

const templateHtml = readFileSync(join(clientDir, "index.html"), "utf8");
const builtTags = [cssFile ? `<link rel="stylesheet" href="${cssFile}" />` : "", `<script type="module" src="${jsFile}"></script>`]
  .filter(Boolean)
  .join("\n    ");
if (!templateHtml.includes('<script type="module" src="./src/main.tsx"></script>')) {
  console.error('client/index.html is missing <script type="module" src="./src/main.tsx"></script>');
  process.exit(1);
}
const html = templateHtml.replace('<script type="module" src="./src/main.tsx"></script>', builtTags);

writeFileSync(join(outDir, "index.html"), html, "utf8");

// Static files that live in client/ (source) and ship next to index.html:
// favicons + android icons (referenced by the manifest), the web app
// manifest itself, and theme-init.js (referenced as ./assets/theme-init.js,
// so it lands in assets/ in both dist and the Pages root sync).
const ROOT_FILES = [
  "favicon.ico",
  "favicon-16x16.png",
  "favicon-32x32.png",
  "apple-touch-icon.png",
  "android-chrome-192x192.png",
  "android-chrome-512x512.png",
  "android-chrome-maskable-192x192.png",
  "android-chrome-maskable-512x512.png",
  "manifest.webmanifest",
];
for (const name of ROOT_FILES) {
  const srcPath = join(clientDir, name);
  if (!existsSync(srcPath)) continue;
  copyFileSync(srcPath, join(outDir, name));
  if (pages) copyFileSync(srcPath, join(rootDir, name));
}
copyFileSync(join(clientDir, "theme-init.js"), join(assetsDir, "theme-init.js"));

// Optional: sync to root index.html + assets/ for GitHub Pages when --pages is passed
if (pages) {
  const rootAssets = join(rootDir, "assets");
  rmSync(rootAssets, { recursive: true, force: true });
  mkdirSync(rootAssets, { recursive: true });
  for (const file of readdirSync(assetsDir)) {
    copyFileSync(join(assetsDir, file), join(rootAssets, file));
  }
  writeFileSync(join(rootDir, "index.html"), html, "utf8");
  console.log(`[build:client] synced static Pages build to root index.html + assets/`);
}

if (existsSync(join(rootDir, "data.json"))) {
  copyFileSync(join(rootDir, "data.json"), join(outDir, "data.json"));
}

console.log(`[build:client] built ${jsFile}${cssFile ? ` + ${cssFile}` : ""} -> client/dist/`);
