import { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

const rootDir = resolve(import.meta.dir, "..");
const clientDir = resolve(import.meta.dir);
const outDir = resolve(clientDir, "dist");
const assetsDir = join(outDir, "assets");

rmSync(outDir, { recursive: true, force: true });
mkdirSync(assetsDir, { recursive: true });

const result = await Bun.build({
  entrypoints: [join(clientDir, "src/main.tsx")],
  outdir: assetsDir,
  target: "browser",
  format: "esm",
  minify: true,
  sourcemap: "linked",
  naming: "[name]-[hash].[ext]",
  define: {
    "process.env.NODE_ENV": JSON.stringify("production"),
  },
});

if (!result.success) {
  for (const log of result.logs) console.error(log);
  process.exit(1);
}

let jsFile = "";
let cssFile = "";
for (const out of result.outputs) {
  const name = basename(out.path);
  if (name.endsWith(".js")) jsFile = `./assets/${name}`;
  if (name.endsWith(".css")) cssFile = `./assets/${name}`;
}

if (!jsFile) {
  console.error("Build produced no JS bundle.");
  process.exit(1);
}

const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
    <meta name="color-scheme" content="dark" />
    <meta name="description" content="Server-side DNS-over-HTTPS (RFC 8484) benchmark and filter comparison tool for 31 public resolvers and custom endpoints." />
    <link rel="icon" href="./favicon.ico" sizes="any" />
    <link rel="icon" type="image/png" sizes="32x32" href="./favicon-32x32.png" />
    <link rel="icon" type="image/png" sizes="16x16" href="./favicon-16x16.png" />
    <link rel="apple-touch-icon" sizes="180x180" href="./apple-touch-icon.png" />
    <meta name="theme-color" content="#0a0e10" />
    <title>DNS Testing Tool — Public DoH Resolver Benchmark</title>
    ${cssFile ? `<link rel="stylesheet" href="${cssFile}" />` : ""}
    <script type="module" src="${jsFile}"></script>
  </head>
  <body>
    <div id="root"></div>
  </body>
</html>
`;

writeFileSync(join(outDir, "index.html"), html, "utf8");

// Optional: sync to root index.html + assets/ for GitHub Pages when --pages is passed
if (process.argv.includes("--pages")) {
  const rootAssets = join(rootDir, "assets");
  rmSync(rootAssets, { recursive: true, force: true });
  mkdirSync(rootAssets, { recursive: true });
  for (const file of readdirSync(assetsDir)) {
    if (file.endsWith(".map")) continue;
    copyFileSync(join(assetsDir, file), join(rootAssets, file));
  }
  writeFileSync(join(rootDir, "index.html"), html, "utf8");
  console.log(`[build:client] synced static Pages build to root index.html + assets/`);
}

if (existsSync(join(rootDir, "data.json"))) {
  copyFileSync(join(rootDir, "data.json"), join(outDir, "data.json"));
}

// Favicon set lives in client/ (source) — copy into dist so the served
// build has it next to index.html, and into the repo root on --pages syncs.
const FAVICON_FILES = [
  "favicon.ico",
  "favicon-16x16.png",
  "favicon-32x32.png",
  "apple-touch-icon.png",
  "android-chrome-192x192.png",
  "android-chrome-512x512.png",
];
for (const name of FAVICON_FILES) {
  const srcPath = join(clientDir, name);
  if (!existsSync(srcPath)) continue;
  copyFileSync(srcPath, join(outDir, name));
  if (process.argv.includes("--pages")) {
    copyFileSync(srcPath, join(rootDir, name));
  }
}

console.log(`[build:client] built ${jsFile}${cssFile ? ` + ${cssFile}` : ""} -> client/dist/`);
