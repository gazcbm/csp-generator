const MAX_INTERACTIONS = 50;
const CLICK_DELAY = 200;

/**
 * Interact with page elements to trigger lazy-loaded resources.
 */
export async function interact(page) {
  // Scroll to bottom to trigger lazy loads
  await page.evaluate(async () => {
    await new Promise((resolve) => {
      let totalHeight = 0;
      const distance = 300;
      const timer = setInterval(() => {
        window.scrollBy(0, distance);
        totalHeight += distance;
        if (totalHeight >= document.body.scrollHeight) {
          clearInterval(timer);
          resolve();
        }
      }, 100);
    });
  });

  // Wait for network to settle after scrolling
  await page.waitForLoadState('networkidle').catch(() => {});

  // Click interactive elements
  const selectors = [
    'button',
    '[role="button"]',
    '[role="tab"]',
    'details > summary',
    '[data-toggle]',
    '[aria-haspopup]',
  ];

  let clicks = 0;
  for (const selector of selectors) {
    if (clicks >= MAX_INTERACTIONS) break;

    const elements = await page.$$(selector);
    for (const el of elements) {
      if (clicks >= MAX_INTERACTIONS) break;

      try {
        const isVisible = await el.isVisible();
        if (!isVisible) continue;

        await el.click({ timeout: 1000 });
        clicks++;
        await new Promise((r) => setTimeout(r, CLICK_DELAY));
      } catch {
        // Element may have been removed or is not clickable
      }
    }
  }

  // Final settle
  await page.waitForLoadState('networkidle').catch(() => {});
}
