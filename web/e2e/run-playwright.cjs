#!/usr/bin/env node
/**
 * Real Chromium browser E2E test suite for Karon Web Console & Landing Page.
 * Exercises ALL 15 Console tabs, Landing Page, Docs Hub, App Deep Dive,
 * Connected Agents & mTLS Expiry Radar, and Ctrl+K Command Palette with
 * strict ZERO uncaught pageerror and ZERO console.error assertions.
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

    console.log('[playwright] 2/7 Verifying Engineering Docs Hub (/docs/getting-started)...');
    await page.goto(`${BASE_URL}/docs/getting-started`, { waitUntil: 'networkidle' });
    await page.waitForSelector('text=Quick Start', { timeout: 15000 });

    console.log('[playwright] 3/7 Loading live Karon Console (/app) & sweeping ALL 15 tabs...');
    await page.goto(`${BASE_URL}/app`, { waitUntil: 'networkidle' });
    await page.waitForSelector('text=Landscape Overview', { timeout: 15000 });

    const tabsToSweep = [
      'Scorecards & Trends',
      'Runtime Policies',
      'Runtime Hardening',
      'License Risk',
      'Org Topology Map',
      'Legacy & EOL Radar',
      'Change Timeline',
      'Compliance & Audit',
      'Slack & ServiceNow',
      'Runtimes & Folders',
      'Vulnerabilities (CVEs)',
      'Libraries (SBOM)',
    ];
    for (const label of tabsToSweep) {
      await page.locator('aside button', { hasText: label }).first().click();
      await page.waitForTimeout(350);
    }

    console.log('[playwright] 4/7 Drilling into Applications -> App Detail -> Renovate & AI Prompts...');
    await page.locator('aside button', { hasText: 'Applications' }).first().click();
    const firstAppRow = page.locator('main tbody tr').first();
    await firstAppRow.waitFor({ timeout: 15000 });
    await firstAppRow.click();
    await page.waitForSelector('text=Export CycloneDX 1.5 SBOM', { timeout: 15000 });
    await page.locator('main button', { hasText: 'Renovate & AI Prompts' }).click();
    await page.waitForTimeout(400);
    await page.locator('main button', { hasText: /Back/i }).first().click();

    console.log('[playwright] 5/7 Verifying Hosts & OS -> Connected Agents & mTLS Expiry Radar...');
    await page.locator('aside button', { hasText: 'Hosts & OS' }).first().click();
    const agentsTabBtn = page.locator('main button', { hasText: /Connected Agents/i }).first();
    await agentsTabBtn.waitFor({ timeout: 15000 });
    await agentsTabBtn.click();
    await page.waitForSelector('text=Online Agents', { timeout: 15000 });
    await page.waitForSelector('text=mTLS Verified', { timeout: 15000 });

    console.log('[playwright] 6/7 Exercising Ctrl+K Zero-Day Command Palette...');
    await page.keyboard.press('Control+k');
    const searchInput = page.locator('input[placeholder*="Search"], input[placeholder*="CVE"], input[placeholder*="log4j"]').first();
    await searchInput.waitFor({ timeout: 10000 });
    await searchInput.fill('log4j');
    await page.waitForTimeout(600);
    await page.keyboard.press('Escape');

    console.log('[playwright] 7/7 Verifying live RBAC Role Preview UI refresh & strict team/read-only isolation...');
    await page.locator('aside button', { hasText: 'Applications' }).first().click();
    await page.locator('main tbody tr').first().waitFor({ timeout: 15000 });
    const adminAppCount = await page.locator('main tbody tr').count();
    assert(adminAppCount >= 3, `expected >=3 admin apps, got ${adminAppCount}`);

    // Switch to a self-fetching tab (Scorecards & Trends) BEFORE changing RBAC dropdown to prove immediate refresh!
    await page.locator('aside button', { hasText: 'Scorecards & Trends' }).first().click();
    await page.locator('main tbody tr').first().waitFor({ timeout: 15000 });
    const adminTeamRows = await page.locator('main tbody tr').count();
    assert(adminTeamRows >= 2, `expected >=2 scorecard teams as admin, got ${adminTeamRows}`);

    const rbacSelect = page.locator('#rbac-demo-select');
    await rbacSelect.waitFor({ timeout: 10000 });
    const firstTeamOpt = await rbacSelect.locator('option[value^="team:"]').first().getAttribute('value');
    assert(firstTeamOpt && firstTeamOpt.startsWith('team:'), `missing team:* option in RBAC dropdown: ${firstTeamOpt}`);

    // Select team_member while on Scorecards tab -> must immediately re-fetch and scope down to 1 team!
    await rbacSelect.selectOption(firstTeamOpt);
    await page.waitForSelector('[data-testid="rbac-scope-banner"]', { timeout: 10000 });
    const bannerText = await page.locator('[data-testid="rbac-scope-banner"]').textContent();
    assert(bannerText && bannerText.includes(firstTeamOpt.slice(5)), `RBAC banner missing team name: ${bannerText}`);
    const syncBtnDisabled = await page.locator('header button', { hasText: /Sync CVEs/i }).first().isDisabled();
    assert(syncBtnDisabled, 'expected Sync CVEs button to be disabled for team_member');

    await page.waitForFunction(
      (maxRows) => document.querySelectorAll('main tbody tr').length > 0 && document.querySelectorAll('main tbody tr').length < maxRows,
      adminTeamRows,
      { timeout: 10000 }
    );
    const scopedTeamRows = await page.locator('main tbody tr').count();
    assert(scopedTeamRows === 1, `expected Scorecards to refresh immediately to 1 team row, got ${scopedTeamRows}`);

    // Check Applications count is strictly smaller than full estate
    await page.locator('aside button', { hasText: 'Applications' }).first().click();
    await page.waitForTimeout(400);
    const scopedAppCount = await page.locator('main tbody tr').count();
    assert(scopedAppCount > 0 && scopedAppCount < adminAppCount, `expected team apps in (0, ${adminAppCount}), got ${scopedAppCount}`);

    // Check Integrations shows restricted SIEM audit notice & disabled Admin Only buttons
    await page.locator('aside button', { hasText: 'Slack & ServiceNow' }).first().click();
    await page.waitForSelector('text=Access restricted: SIEM audit logs', { timeout: 10000 });

    // Switch to security_auditor (full estate read-only)
    await rbacSelect.selectOption('security_auditor');
    await page.locator('[data-testid="rbac-scope-banner"]', { hasText: 'Security Auditor (Read-Only)' }).waitFor({ timeout: 10000 });
    await page.locator('aside button', { hasText: 'Applications' }).first().click();
    await page.waitForFunction(
      (expected) => document.querySelectorAll('main tbody tr').length === expected,
      adminAppCount,
      { timeout: 10000 }
    );
    assert(
      await page.locator('header button', { hasText: /Sync CVEs/i }).first().isDisabled(),
      'expected Sync CVEs button to stay disabled for security_auditor'
    );

    // Reset back to Admin and verify full control restored
    await page.locator('[data-testid="rbac-scope-banner"] button', { hasText: 'Reset to Admin' }).click();
    await page.waitForFunction(() => !document.querySelector('[data-testid="rbac-scope-banner"]'), null, { timeout: 10000 });
    assert(
      !(await page.locator('header button', { hasText: /Sync CVEs/i }).first().isDisabled()),
      'expected Sync CVEs button to be re-enabled for admin'
    );

    assert(pageErrors.length === 0, `Uncaught browser page errors: ${JSON.stringify(pageErrors)}`);
    assert(consoleErrors.length === 0, `Browser console.error messages: ${JSON.stringify(consoleErrors)}`);

    console.log('PASS: Playwright Chromium E2E verified Landing, Docs, ALL 15 Console tabs, App Deep Dive, Agents mTLS, Cmd+K & Live RBAC Switching with ZERO errors!');
  } finally {
    await browser.close();
  }
}

run().catch((err) => {
  console.error('FAIL:', err);
  process.exit(1);
});
