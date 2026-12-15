#!/usr/bin/env node
/**
 * Real Chromium browser E2E test suite for Karon Web Console & Landing Page.
 * Verifies zero uncaught exceptions / console errors across every core workflow
 * against a real running karon-server (mock-prod or --seed-demo).
 *
 * Usage:
 *   KARON_E2E_URL=http://127.0.0.1:8080 node web/e2e/run-playwright.cjs
 */

const { chromium } = require('playwright');

const BASE_URL = (process.env.KARON_E2E_URL || 'http://127.0.0.1:8080').replace(/\/$/, '');

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`ASSERTION FAILED: ${msg}`);
  }
}

async function run() {
  const launchOpts = { headless: true };
  if (process.env.PLAYWRIGHT_CHANNEL) {
    launchOpts.channel = process.env.PLAYWRIGHT_CHANNEL;
  }
  if (process.env.PLAYWRIGHT_EXECUTABLE_PATH) {
    launchOpts.executablePath = process.env.PLAYWRIGHT_EXECUTABLE_PATH;
  }
  const browser = await chromium.launch(launchOpts);
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const pageErrors = [];
  const consoleErrors = [];
  page.on('pageerror', (err) => pageErrors.push(String(err)));
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });

  try {
    console.log(`[playwright] 1/7 Verifying Landing Page at ${BASE_URL}/ ...`);
    await page.goto(`${BASE_URL}/`, { waitUntil: 'networkidle' });
    await page.waitForSelector('h1', { timeout: 15000 });
    const h1Text = await page.locator('h1').first().textContent();
    assert(h1Text && h1Text.trim().length > 5, `empty landing page h1: ${h1Text}`);

    console.log('[playwright] 2/7 Navigating to Engineering Docs Hub (/docs/getting-started)...');
    await page.goto(`${BASE_URL}/docs/getting-started`, { waitUntil: 'networkidle' });
    await page.waitForSelector('text=Quick Start', { timeout: 15000 });

    console.log('[playwright] 3/7 Loading live Karon Console (/app) & Overview KPIs...');
    await page.goto(`${BASE_URL}/app`, { waitUntil: 'networkidle' });
    await page.waitForSelector('text=Landscape Overview', { timeout: 15000 });
    await page.waitForSelector('text=Applications', { timeout: 15000 });

    console.log('[playwright] 4/7 Drilling into Applications -> App Detail (zero blank-screen check)...');
    await page.locator('aside button', { hasText: 'Applications' }).first().click();
    const firstAppRow = page.locator('main tbody tr').first();
    await firstAppRow.waitFor({ timeout: 15000 });
    await firstAppRow.click();
    await page.waitForSelector('text=Export CycloneDX 1.5 SBOM', { timeout: 15000 });
    await page.locator('main button', { hasText: 'Renovate & AI Prompts' }).click();
    await page.waitForTimeout(400);
    await page.locator('main button', { hasText: /Back/i }).first().click();

    console.log('[playwright] 5/7 Checking Hosts & OS -> Connected Agents & mTLS Expiry Radar...');
    await page.locator('aside button', { hasText: 'Hosts & OS' }).first().click();
    const agentsTabBtn = page.locator('main button', { hasText: /Connected Agents/i }).first();
    await agentsTabBtn.waitFor({ timeout: 15000 });
    await agentsTabBtn.click();
    await page.waitForSelector('text=Online Agents', { timeout: 15000 });
    await page.waitForSelector('text=mTLS Verified', { timeout: 15000 });

    console.log('[playwright] 6/7 Checking Org Topology Map & Vulnerabilities (CVEs)...');
    await page.locator('aside button', { hasText: 'Org Topology Map' }).first().click();
    await page.waitForTimeout(800);
    await page.locator('aside button', { hasText: 'Vulnerabilities (CVEs)' }).first().click();
    await page.waitForTimeout(800);

    console.log('[playwright] 7/7 Exercising Cmd+K / Ctrl+K Zero-Day Command Palette...');
    await page.keyboard.press('Control+k');
    const searchInput = page.locator('input[placeholder*="Search"], input[placeholder*="CVE"], input[placeholder*="log4j"]').first();
    await searchInput.waitFor({ timeout: 10000 });
    await searchInput.fill('log4j');
    await page.waitForTimeout(600);
    await page.keyboard.press('Escape');

    assert(pageErrors.length === 0, `Uncaught browser page errors: ${JSON.stringify(pageErrors)}`);
    assert(consoleErrors.length === 0, `Browser console.error messages: ${JSON.stringify(consoleErrors)}`);

    console.log('PASS: Playwright Chromium real-browser E2E verified 7/7 workflows with ZERO errors!');
  } finally {
    await browser.close();
  }
}

run().catch((err) => {
  console.error('FAIL:', err);
  process.exit(1);
});
