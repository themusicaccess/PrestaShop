/* global document, window, performance */
import testContext from '@utils/testContext';
import {expect} from 'chai';
import {
  boCustomerGroupsCreatePage,
  boCustomerGroupsPage,
  boCustomerSettingsPage,
  boDashboardPage,
  boLoginPage,
  type BrowserContext,
  type Page,
  utilsPlaywright,
} from '@prestashop-core/ui-testing';

const baseContext: string = 'functional_BO_shopParameters_customerSettings_groups_legacyHelperControls';
const actionTimeout = 30_000;
const attributePolicy = "script-src-attr 'none'";
const canaryId = 'legacy-helper-csp-canary';

// Experimental exception: selectors intentionally remain in this campaign.
const refreshSelector = '#form-group a.js-refresh-list';
const nameSelector = '#group_form input[id^="name_"]:visible';
const reductionSelector = '#group_form #reduction';

async function withCleanup(
  action: () => Promise<void>,
  cleanup: Array<() => Promise<unknown>>,
): Promise<void> {
  const failures: unknown[] = [];

  try {
    await action();
  } catch (error) {
    failures.push(error);
  }

  for (let index = 0; index < cleanup.length; index++) {
    try {
      await cleanup[index]();
    } catch (error) {
      failures.push(error);
    }
  }

  if (failures.length === 1) {
    throw failures[0];
  }

  if (failures.length > 1) {
    const details = failures.map((error) => (
      error instanceof Error ? error.stack || error.message : String(error)
    )).join('\n\n');

    throw new AggregateError(failures, details);
  }
}

async function installAttributePolicy(page: Page, enforced: boolean): Promise<void> {
  const origin = new URL(page.url()).origin;
  page.on('framenavigated', (frame) => {
    if (frame === page.mainFrame()) console.info('[replay] main frame navigated');
  });
  page.on('requestfailed', (request) => {
    console.info('[replay] request failed', request.resourceType());
  });
  
  await page.route('**/*', async (route) => {
    const request = route.request();
    if (!request.isNavigationRequest() || request.frame() !== page.mainFrame()
        || new URL(request.url()).origin !== origin) {
      await route.continue();
      return;
    }
    
    let stage = 'fetch';
    console.info('[replay] fetch:start');
    try {
      const response = await route.fetch({maxRedirects: 0, timeout: actionTimeout / 2});
      const headers = response.headers();
      const isHtml = (headers['content-type'] || '').toLowerCase().includes('text/html');
      console.info('[replay] fetch:done', response.status(), isHtml);
      if (enforced && response.status() >= 200 && response.status() < 300 && isHtml) {
        headers['content-security-policy'] = [
          headers['content-security-policy'],
          attributePolicy,
          ].filter(Boolean).join(', ');
      }
      stage = 'fulfill';
      console.info('[replay] fulfill:start');
      await route.fulfill({response, headers});
      console.info('[replay] fulfill:done');
    } catch (error) {
      const category = /CERT|SSL|TLS/i.test(String(error)) ? 'TLS' : 'other';
      console.error('[replay] error', stage, category, error instanceof Error ? error.name : 'unknown');
      await route.abort().catch(() => {});
    }
  });
}

async function checkAttributeCsp(page: Page, enforced: boolean): Promise<void> {
  const probe = await page.evaluateHandle(({id, policy}) => {
    if (document.getElementById(id)) {
      throw new Error('CSP canary ID already exists');
    }

    const button = document.createElement('button');
    button.id = id;
    button.type = 'button';
    button.textContent = 'CSP canary';
    Object.assign(button.style, {
      position: 'fixed',
      top: '50%',
      left: '50%',
      zIndex: '2147483647',
    });
    document.body.append(button);

    let delivered = false;
    let blocked = false;

    const onViolation = (event: SecurityPolicyViolationEvent): void => {
      const matchesPolicy = event.originalPolicy
        .split(';')
        .some((directive) => directive.trim() === policy);

      if (
        event.target === button
        && event.disposition === 'enforce'
        && event.effectiveDirective === 'script-src-attr'
        && event.blockedURI === 'inline'
        && matchesPolicy
      ) {
        blocked = true;
      }
    };

    document.addEventListener('securitypolicyviolation', onViolation, true);
    button.addEventListener('click', () => {
      delivered = true;
    });

    try {
      button.setAttribute('onclick', "this.dataset.inlineRan = 'yes'");
    } catch (error) {
      document.removeEventListener('securitypolicyviolation', onViolation, true);
      button.remove();
      throw error;
    }

    return {
      wasBlocked: () => blocked,
      read: () => ({
        delivered,
        inlineRan: button.dataset.inlineRan === 'yes',
        blocked,
      }),
      cleanup: () => {
        document.removeEventListener('securitypolicyviolation', onViolation, true);
        button.remove();
      },
    };
  }, {id: canaryId, policy: attributePolicy});

  await withCleanup(async () => {
    await page.locator(`#${canaryId}`).click();

    if (enforced) {
      const observed = await page.waitForFunction(
        (state) => state.wasBlocked(),
        probe,
        {timeout: 10_000, polling: 50},
      );
      await observed.dispose();
    }

    const result = await probe.evaluate((state) => state.read());
    const message = enforced
      ? 'The canary must receive a click and report enforced attribute blocking'
      : 'The baseline document must permit this inline canary';

    expect(result, message).to.deep.equal({
      delivered: true,
      inlineRan: !enforced,
      blocked: enforced,
    });
  }, [
    () => probe.evaluate((state) => state.cleanup()),
    () => probe.dispose(),
  ]);
}

[false, true].forEach((enforced: boolean) => {
  const mode = enforced ? 'enforced' : 'baseline';

  describe(`BO - Customer Groups : Experimental legacy controls (${mode})`, function () {
    this.timeout(120_000);

    let browserContext: BrowserContext | undefined;
    let page: Page;

    before(async function () {
      expect(this.browser.browserType().name(), 'This experiment requires Chromium')
        .to.equal('chromium');

      browserContext = await utilsPlaywright.createBrowserContext(this.browser);
      page = await utilsPlaywright.newTab(browserContext);
      page.setDefaultTimeout(actionTimeout);
      page.setDefaultNavigationTimeout(actionTimeout);
    });

    after(async function () {
      if (browserContext) {
        await utilsPlaywright.closeBrowserContext(browserContext);
      }
    });

    it('should login in BO', async function () {
      await testContext.addContextItem(this, 'testIdentifier', `login${mode}`, baseContext);
      await boLoginPage.goTo(page, global.BO.URL);
      await boLoginPage.successLogin(page, global.BO.EMAIL, global.BO.PASSWD);

      expect(await boDashboardPage.getPageTitle(page))
        .to.contains(boDashboardPage.pageTitle);
    });

    it('should open Groups', async function () {
      await testContext.addContextItem(this, 'testIdentifier', `openGroups${mode}`, baseContext);
      await boDashboardPage.goToSubMenu(
        page,
        boDashboardPage.shopParametersParentLink,
        boDashboardPage.customerSettingsLink,
      );
      await boCustomerSettingsPage.closeSfToolBar(page);

      await boCustomerSettingsPage.goToGroupsPage(page);
      
      expect(await boCustomerGroupsPage.getPageTitle(page))
        .to.contains(boCustomerGroupsPage.pageTitle);
    });
    
    it('should reload Groups through observed response replay', async function () {
      await testContext.addContextItem(this, 'testIdentifier', `replaySetup${mode}`, baseContext);
      await installAttributePolicy(page, enforced);
      
      const response = await page.reload({waitUntil: 'commit', timeout: actionTimeout});
      console.info('[replay] commit', response?.status());
      await page.waitForLoadState('domcontentloaded', {timeout: actionTimeout});
      console.info('[replay] DOMContentLoaded');
      await page.waitForLoadState('load', {timeout: actionTimeout});
      console.info('[replay] load');
      await checkAttributeCsp(page, enforced);
    });
    
    [false, true].forEach((keyboard: boolean) => {
      it(`should reload Groups using ${keyboard ? 'Enter' : 'the icon'}`, async function () {
        await testContext.addContextItem(this, 'testIdentifier', `refresh${mode}${keyboard}`, baseContext);

        const refreshLink = page.locator(refreshSelector);
        expect(await refreshLink.count(), 'Expected one marked HelperList refresh link').to.equal(1);
        expect(await refreshLink.getAttribute('href')).to.equal('#');

        await page.waitForLoadState('load');

        // A nonempty fragment makes accidental default "#" navigation observable.
        // The DOM marker also distinguishes a new document from the existing one.
        await page.evaluate(() => {
          const url = new URL(window.location.href);
          url.hash = 'legacy-csp-refresh-probe';
          window.history.replaceState(window.history.state, '', url.href);
          document.documentElement.setAttribute('data-legacy-csp-document', 'yes');
        });

        const originalUrl = page.url();

        await Promise.all([
          page.waitForEvent('load', {timeout: actionTimeout}),
          keyboard
            ? refreshLink.press('Enter')
            : refreshLink.locator('i.process-icon-refresh').click(),
        ]);

        const navigation = await page.evaluate(() => {
          const entry = performance.getEntriesByType('navigation')[0] as
            PerformanceNavigationTiming | undefined;

          return {
            type: entry?.type ?? null,
            oldDocument: document.documentElement.hasAttribute('data-legacy-csp-document'),
          };
        });

        expect(page.url(), 'Refresh must preserve the complete current URL').to.equal(originalUrl);
        expect(navigation).to.deep.equal({type: 'reload', oldDocument: false});
        await checkAttributeCsp(page, enforced);
      });
    });

    it('should dispatch translated-input keyups and exclude arrows', async function () {
      await testContext.addContextItem(this, 'testIdentifier', `friendlyUrlKeys${mode}`, baseContext);
      await boCustomerGroupsPage.goToNewGroupPage(page);

      expect(await boCustomerGroupsCreatePage.getPageTitle(page))
        .to.contains(boCustomerGroupsCreatePage.pageTitleCreate);
      await checkAttributeCsp(page, enforced);

      const nameInput = page.locator(nameSelector);
      const reductionInput = page.locator(reductionSelector);

      expect(await nameInput.count(), 'Expected one visible translated name input').to.equal(1);
      expect(await reductionInput.count(), 'Expected one discount input').to.equal(1);
      expect(await nameInput.getAttribute('data-update-friendly-url')).to.equal('1');
      expect(await nameInput.getAttribute('onkeyup')).to.equal(null);
      expect(await reductionInput.getAttribute('data-update-friendly-url')).to.equal(null);

      const probe = await nameInput.evaluateHandle((input: HTMLInputElement) => {
        const originalValue = input.value;
        const originalMarker = input.getAttribute('data-update-friendly-url');
        const descriptor = Object.getOwnPropertyDescriptor(window, 'updateFriendlyURL');

        if (
          !descriptor
          || descriptor.writable !== true
          || typeof descriptor.value !== 'function'
        ) {
          throw new Error('Expected a writable own global updateFriendlyURL function');
        }

        const original = descriptor.value as (...args: unknown[]) => unknown;
        let calls = 0;
        const errors: string[] = [];

        const wrapped = function (this: unknown, ...args: unknown[]): unknown {
          calls += 1;

          try {
            return Reflect.apply(original, this, args);
          } catch (error) {
            errors.push(String(error));
            throw error;
          }
        };

        Object.defineProperty(window, 'updateFriendlyURL', {...descriptor, value: wrapped});

        return {
          calibrate: () => {
            Reflect.apply(wrapped, window, []);
            const observed = calls;
            calls = 0;

            return observed;
          },
          read: () => {
            if (Object.getOwnPropertyDescriptor(window, 'updateFriendlyURL')?.value !== wrapped) {
              throw new Error('The updater spy was replaced during the test');
            }

            return {calls, errors: [...errors]};
          },
          removeMarker: () => {
            input.removeAttribute('data-update-friendly-url');
          },
          restoreMarker: () => {
            if (originalMarker === null) {
              input.removeAttribute('data-update-friendly-url');
            } else {
              input.setAttribute('data-update-friendly-url', originalMarker);
            }
          },
          restoreInput: () => {
            Reflect.set(input, 'value', originalValue);
          },
          restore: () => {
            Object.defineProperty(window, 'updateFriendlyURL', descriptor);
          },
        };
      });

      await withCleanup(async () => {
        expect(await probe.evaluate((state) => state.calibrate()), 'Spy calibration').to.equal(1);
        expect(await probe.evaluate((state) => state.read())).to.deep.equal({calls: 0, errors: []});

        // The same input must stop updating when its marker is absent.
        await withCleanup(async () => {
          await probe.evaluate((state) => state.removeMarker());
          await nameInput.press('Shift');
          expect(await probe.evaluate((state) => state.read())).to.deep.equal({calls: 0, errors: []});
        }, [
          () => probe.evaluate((state) => state.restoreMarker()),
        ]);

        // Negative control: a nontranslated HelperForm input must not call this updater.
        await reductionInput.press('Shift');
        expect(await probe.evaluate((state) => state.read())).to.deep.equal({calls: 0, errors: []});

        const cases = [
          {key: 'a', calls: 1},
          {key: 'ArrowLeft', calls: 1},
          {key: 'ArrowUp', calls: 1},
          {key: 'ArrowRight', calls: 1},
          {key: 'ArrowDown', calls: 1},
          {key: 'Backspace', calls: 2},
        ];

        await nameInput.focus();
        let previousCalls = 0;

        for (let index = 0; index < cases.length; index++) {
          await withCleanup(async () => {
            await page.keyboard.down(cases[index].key);
            expect(
              await probe.evaluate((state) => state.read()),
              `Updater observation before keyup for ${cases[index].key}`,
            ).to.deep.equal({calls: previousCalls, errors: []});
          }, [
            () => page.keyboard.up(cases[index].key),
          ]);

          expect(
            await probe.evaluate((state) => state.read()),
            `Updater observation after ${cases[index].key}`,
          ).to.deep.equal({calls: cases[index].calls, errors: []});
          previousCalls = cases[index].calls;
        }
      }, [
        () => probe.evaluate((state) => state.restore()),
        () => probe.evaluate((state) => state.restoreMarker()),
        () => probe.evaluate((state) => state.restoreInput()),
        () => probe.dispose(),
      ]);
    });
  });
});
