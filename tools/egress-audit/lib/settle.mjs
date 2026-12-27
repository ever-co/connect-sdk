// When a page of the browser walk is ready to be read. A page has settled once it has been quiet for
// a while: no element of any frame's body came or went, no URL it points at changed, and no request
// was started or is still unanswered. Text, classes and styles may change (a clock, a chart).
//
// Quiet is counted in samples the page itself answered, not in time that passed: a page that gets
// little processor time answers late, so it is given longer.
//
// A route opened inside the document already loaded (hash routing) has to show more than quiet: the
// page of the route before is quiet too, for as long as the new one is on its way. It has rendered
// once an element that was on screen before the navigation is gone and a new one is there. A route
// that shows no such thing (a router that keeps the view, one that dropped the navigation) is not
// taken as rendered: browser.mjs opens it again in a fresh document.
import { pageRefs } from './dom-refs.mjs';

/** Between two samples, and what one quiet sample counts for. */
const TICK_MS = 100;
/** Quiet that settles a page. */
export const QUIET_MS = 500;
/**
 * Quiet that settles a page nothing else speaks for: an app that starts in a fresh document (its
 * code may still be compiled while nothing moves) and the page a sign-in ends on.
 */
export const QUIET_ALONE_MS = 2000;
/** Quiet after which a route that did not replace the page before it is no longer waited for. */
const NOT_RENDERED_MS = 5000;
/** A data request unanswered for this long is one the app keeps open (a long poll, a stream). */
const HELD_OPEN_MS = 15000;

/** Requests the page is not waiting for: they stay open, or nothing is rendered from them. */
const NOT_AWAITED = new Set(['websocket', 'eventsource', 'ping', 'media']);
/** What a route is rendered with: waited for however long it takes. */
const CODE = new Set(['document', 'script', 'stylesheet']);

/** Follows a page's requests: how many it started, which are unanswered, which it keeps open. */
export function trackRequests(page) {
  const open = new Map();
  let started = 0;
  page.on('request', (r) => {
    const type = r.resourceType();
    if (NOT_AWAITED.has(type)) return;
    started += 1;
    open.set(r, { at: Date.now(), type });
  });
  const answered = (r) => open.delete(r);
  page.on('requestfinished', answered);
  page.on('requestfailed', answered);
  return {
    /** What a document that is being left still waits for concerns no route any more. */
    forget: () => open.clear(),
    state(heldOpenMs) {
      const waiting = [];
      const held = [];
      for (const [r, { at, type }] of open)
        (CODE.has(type) || Date.now() - at < heldOpenMs ? waiting : held).push({ method: r.method(), url: r.url() });
      return { started, waiting, held };
    },
  };
}

/**
 * Runs in the page (serialised by Playwright, so it uses nothing from this module): answers a
 * function that compares the elements of the body, open shadow roots included, with those of its last
 * call (same) and with those of its first (swapped: one is gone and another is there).
 */
function elementProbe() {
  const read = () => {
    const all = [];
    const visit = (root) => {
      for (const el of root.querySelectorAll('*')) {
        all.push(el);
        if (el.shadowRoot) visit(el.shadowRoot);
      }
    };
    visit(document.body ?? document);
    return all;
  };
  const first = read();
  const known = new Set(first);
  let last = first;
  let swapped = false;
  return () => {
    const now = read();
    const same = now.length === last.length && now.every((el, i) => el === last[i]);
    last = now;
    if (!swapped && !same) {
      const current = new Set(now);
      swapped = first.some((el) => !current.has(el)) && now.some((el) => !known.has(el));
    }
    return { same, swapped };
  };
}

/** Watches the elements of every frame of a page from its first sample on. */
export function watchElements(page) {
  const probes = new Map();
  let swapped = false;
  const look = async (frame) => {
    const main = frame === page.mainFrame();
    const probe = probes.get(frame);
    try {
      if (probe?.handle) {
        const seen = await probe.handle.evaluate((sample) => sample());
        if (main && seen.swapped) swapped = true;
        return seen.same;
      }
      probes.set(frame, { handle: await frame.evaluateHandle(elementProbe) });
      return false;
    } catch {
      // Another document loaded in the frame, or it went away. An inner frame that stays unreadable
      // is quiet (there is nothing in it to read either); the page itself never is.
      if (main && probe?.handle) swapped = true;
      probes.set(frame, { handle: null });
      return !main && probe !== undefined && probe.handle === null;
    }
  };
  return {
    /** {same, swapped}: nothing changed since the last sample; the page of the first one is gone. */
    async sample() {
      const same = await Promise.all(page.frames().map(look));
      return { same: same.every(Boolean), swapped };
    },
    dispose: () => Promise.all([...probes.values()].map((p) => p.handle?.dispose().catch(() => {}))),
  };
}

/** The promise, or an error when it is not answered in time (a page that is busy answers nothing). */
export async function within(promise, ms) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('the page did not answer')), Math.max(0, ms));
  });
  try {
    return await Promise.race([promise, late]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Waits until the page has settled and answers {refs, rendered, held[]}: its references as they were
 * all through the quiet time (each with `route`), whether the page of the watch's first sample was
 * replaced, and the requests it keeps open ({method, url}, not redacted). opts: {requests (trackRequests), watch (watchElements,
 * by default one that starts here), route, redact, quietMs, deadline (ms since the epoch), budgetMs
 * (the time the deadline gave, for the message), mustRender (a page that is quiet but not replaced is
 * waited for longer), gaveUp() (a page that is quiet and not replaced will not be)}. Throws when the
 * page has not settled by the deadline.
 */
export async function settle(page, opts) {
  const { requests, route, redact, quietMs = QUIET_MS, deadline, budgetMs, mustRender = false, gaveUp = () => false } = opts;
  const watch = opts.watch ?? watchElements(page);
  const heldOpenMs = Math.min(HELD_OPEN_MS, budgetMs / 2);
  let why = 'it did not answer';
  let before = null;
  let quiet = 0;
  try {
    while (Date.now() < deadline) {
      const [elements, refs] = await within(Promise.all([watch.sample(), pageRefs(page, route, redact)]), deadline - Date.now());
      const { started, waiting, held } = requests.state(heldOpenMs);
      const now = `${started} ${JSON.stringify(refs)}`;
      const still = elements.same && now === before && waiting.length === 0;
      before = now;
      quiet = still ? quiet + TICK_MS : 0;
      if (waiting.length > 0) why = `${waiting.length} request(s) unanswered, for example ${waiting[0].method} ${redact(waiting[0].url)}`;
      else if (!still) why = 'its elements, links or requests kept changing';
      if (quiet >= quietMs && (!mustRender || elements.swapped || quiet >= NOT_RENDERED_MS || gaveUp()))
        return { refs, rendered: elements.swapped, held };
      await page.waitForTimeout(TICK_MS);
    }
  } catch (error) {
    if (Date.now() < deadline) throw error;
  } finally {
    await watch.dispose();
  }
  throw new Error(`the page did not settle in ${Math.round(budgetMs / 1000)} s: ${why}`);
}
