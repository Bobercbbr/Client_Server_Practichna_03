const { execSync } = require("node:child_process");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const shots = path.join(root, "docs", "screenshots");

function loadPlaywright() {
  try {
    return require("playwright");
  } catch {
    const globalRoot = execSync("npm root -g", { encoding: "utf8" }).trim();
    return require(path.join(globalRoot, "playwright"));
  }
}

const { chromium } = loadPlaywright();

(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({
    viewport: { width: 1500, height: 1050 },
    deviceScaleFactor: 1,
  });

  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("response", (r) => {
    if (r.status() >= 400) problems.push(`HTTP ${r.status()} ${r.url()}`);
  });

  await page.goto("http://127.0.0.1:8025/", { waitUntil: "networkidle" });
  await page.waitForFunction(
    () => document.body.innerText.includes("КРИТИЧНА АВАРІЯ"),
    { timeout: 15000 }
  );
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(shots, "06-mailpit-inbox.png") });

  const link = page.locator('a[href^="/view/"]').first();
  await link.click();
  await page.waitForURL(/\/view\//, { timeout: 10000 });
  await page.waitForFunction(
    () => document.body.innerText.includes("Attachment (1)"),
    { timeout: 15000 }
  );
  await page.waitForTimeout(1200);
  await page.screenshot({ path: path.join(shots, "07-mailpit-html.png") });

  const attachmentButton = page.locator("button:visible", {
    hasText: "Show attachment details",
  }).first();
  if (await attachmentButton.count()) {
    await attachmentButton.click();
    await page.waitForTimeout(900);
  }
  await page.screenshot({ path: path.join(shots, "08-mailpit-attachment.png") });

  const bodyText = await page.locator("body").innerText();
  const expected = ["dispatcher-agent-01", "incident_report.log"];
  const missing = expected.filter((x) => !bodyText.includes(x));
  if (missing.length) problems.push(`у листі немає: ${missing.join(", ")}`);

  await browser.close();

  console.log("Mailpit: HTTP 200 OK");
  console.log("Console errors:", problems.length ? problems : "none");
  process.exitCode = problems.length ? 1 : 0;
})();
