import { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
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

const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
    <!-- CSP: script-src 'self' (theme-init.js is external for this reason).
         connect-src allows any https: because the static build talks DoH
         directly to the 30 resolver endpoints, user-entered custom DoH /
         CORS-proxy URLs, and ipleak.net for the leak test; localhost http
         is allowed for a locally-run proxy. style-src needs
         'unsafe-inline' for React inline styles. No font-src hosts: system
         font stacks only. -->
    <meta
      http-equiv="Content-Security-Policy"
      content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
    />
    <meta name="color-scheme" content="dark light" />
    <meta
      name="description"
      content="Benchmark and filter comparison for 30 public DNS-over-HTTPS (RFC 8484) resolvers and custom endpoints, scored on privacy and threat blocking. Runs server-side or live in your browser."
    />
    <meta property="og:type" content="website" />
    <meta property="og:title" content="DNS Testing Tool — Public DoH Resolver Benchmark" />
    <meta
      property="og:description"
      content="Benchmark and filter comparison for 30 public DNS-over-HTTPS resolvers and custom endpoints, scored on privacy and threat blocking."
    />
    <meta property="og:url" content="https://error7.github.io/DNS-test/" />
    <meta name="twitter:card" content="summary" />
    <link rel="icon" href="./favicon.ico" sizes="any" />
    <link rel="icon" type="image/png" sizes="32x32" href="./favicon-32x32.png" />
    <link rel="icon" type="image/png" sizes="16x16" href="./favicon-16x16.png" />
    <link rel="apple-touch-icon" sizes="180x180" href="./apple-touch-icon.png" />
    <link rel="manifest" href="./manifest.webmanifest" />
    <meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0a0e10" />
    <meta name="theme-color" media="(prefers-color-scheme: light)" content="#f6f8f9" />
    <title>DNS Testing Tool — Public DoH Resolver Benchmark</title>
    <script src="./assets/theme-init.js"></script>
    ${cssFile ? `<link rel="stylesheet" href="${cssFile}" />` : ""}
    <script type="module" src="${jsFile}"></script>
  </head>
  <body>
    <div id="root"></div>
    <noscript>
      <p style="font-family: system-ui, sans-serif; padding: 24px">
        The DNS Testing Tool needs JavaScript: the leaderboard, in-browser DoH runner, and leak test all run
        client-side. Enable JavaScript, or read the raw daily snapshot in
        <a href="./data.json">data.json</a>.
      </p>
    </noscript>
  </body>
</html>
`;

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
