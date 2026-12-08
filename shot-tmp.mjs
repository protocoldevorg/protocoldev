import { chromium } from "playwright-core";
import { spawn } from "node:child_process";
const s = spawn("python3", ["-m", "http.server", "6101", "--directory", "protocols/a2a/dist"], { stdio: "ignore" });
await new Promise(r => setTimeout(r, 2000));
const browser = await chromium.launch({ executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" });
for (const w of [320, 390, 768, 1440]) {
  const page = await browser.newPage({ viewport: { width: w, height: 780 } });
  await page.goto("http://127.0.0.1:6101/", { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(1000);
  const info = await page.evaluate(() => {
    const out = { scrollWidth: document.documentElement.scrollWidth, innerWidth, offenders: [] };
    for (const el of document.querySelectorAll("*")) {
      const r = el.getBoundingClientRect();
      if (r.right > innerWidth + 1) out.offenders.push({ cls: String(el.className).slice(0, 40), right: Math.round(r.right) });
    }
    out.offenders = out.offenders.slice(0, 6);
    return out;
  });
  console.log(w, JSON.stringify(info));
  await page.close();
}
await browser.close(); s.kill();
