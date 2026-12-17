#!/usr/bin/env node
/**
 * Karon Reproducible Demo Screenshot & Video Auto-Refresh Script (Playwright)
 *
 * Captures Retina 1440x900 PNG screenshots (and optional WebM video clip) across
 * every core Karon console view against a live server (e.g. `make mock-prod`,
 * local `karon-server --seed-demo`, or `karon-cloud-lab`). Zero secrets required.
 *
 * Usage:
 *   node scripts/record-demo.mjs \
 *     --url http://127.0.0.1:8080/app \
 *     --out-dir ./demo-out \
 *     --record-video
 */

import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

function parseArgs(argv) {
  const opts = {
    url: process.env.KARON_DEMO_URL || 'http://127.0.0.1:8080/app',
    outDir: process.env.KARON_DEMO_OUT_DIR || './demo-out',
    width: 1440,
    height: 900,
    recordVideo: false,
    pauseMs: 1200,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--url' && argv[i + 1]) opts.url = argv[++i];
    else if (arg === '--out-dir' && argv[i + 1]) opts.outDir = argv[++i];
    else if (arg === '--width' && argv[i + 1]) opts.width = Number(argv[++i]) || 1440;
    else if (arg === '--height' && argv[i + 1]) opts.height = Number(argv[++i]) || 900;
    else if (arg === '--pause-ms' && argv[i + 1]) opts.pauseMs = Number(argv[++i]) || 1200;
    else if (arg === '--record-video') opts.recordVideo = true;
    else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node scripts/record-demo.mjs [--url http://127.0.0.1:8080/app] [--out-dir ./demo-out] [--record-video] [--pause-ms 1200]',
      );
      process.exit(0);
    }
  }
  return opts;
}

const TABS = [
  { slug: '01_overview', tab: 'overview', label: 'Overview KPIs' },
  { slug: '02_hosts', tab: 'hosts', label: 'Hosts & OS' },
  { slug: '03_topology', tab: 'map', label: 'Org Topology & Attack Paths' },
  { slug: '04_runtimes', tab: 'runtimes', label: 'Runtimes & Served Folders' },
  { slug: '05_vulnerabilities', tab: 'vulnerabilities', label: 'Vulnerabilities & CISA KEV' },
  { slug: '06_legacy_eol', tab: 'legacy', label: 'Legacy & EOL Radar' },
  { slug: '07_posture', tab: 'posture', label: 'Runtime Hardening' },
  { slug: '08_compliance', tab: 'compliance', label: 'Compliance & TLS' },
  { slug: '09_policies', tab: 'policies', label: 'Runtime Policies' },
  { slug: '10_integrations', tab: 'integrations', label: 'Integrations & Fix Kits' },
];

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  await mkdir(opts.outDir, { recursive: true });

  let playwright;
  try {
    playwright = await import('playwright');
  } catch {
    console.error(
      'Playwright is not installed. Run `npx --prefix web playwright install chromium` or install `playwright` first.',
    );
    process.exit(1);
  }

  const browser = await playwright.chromium.launch({ headless: true });
  const contextOpts = {
    viewport: { width: opts.width, height: opts.height },
    deviceScaleFactor: 2,
  };
  if (opts.recordVideo) {
    contextOpts.recordVideo = {
      dir: opts.outDir,
      size: { width: opts.width, height: opts.height },
    };
  }

  const context = await browser.newContext(contextOpts);
  const page = await context.newPage();

  const baseURL = new URL(opts.url);
  console.log(`Recording Karon demo from ${baseURL.href} -> ${path.resolve(opts.outDir)}`);

  for (const step of TABS) {
    const target = new URL(baseURL.href);
    target.searchParams.set('tab', step.tab);
    await page.goto(target.href, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(opts.pauseMs);

    const shotPath = path.join(opts.outDir, `${step.slug}.png`);
    await page.screenshot({ path: shotPath, fullPage: false });
    console.log(`  [captured] ${step.label} -> ${shotPath}`);
  }

  const video = page.video();
  await context.close();
  await browser.close();

  if (video) {
    const videoPath = await video.path();
    console.log(`  [video] Saved walkthrough clip -> ${videoPath}`);
  }
  console.log('Done.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
