// When a page of the browser walk is ready to be read. A page has settled once it has been quiet for
// a while: the elements of every frame and the URLs they point at stayed the same, and no request was
// started or is still unanswered. Text, classes and styles may change (a clock, a chart), an element
// may be replaced by its like, and a request the page already had an answer to may be made again (a
// poll).
//
// Quiet is counted in samples the page itself answered, not in time that passed: a page that gets
// little processor time answers late, so it is given longer.
//
// A route opened inside the document already loaded (hash routing) has to show more than quiet: the
// page of the route before is quiet too, for as long as the new one is on its way. It has rendered
// once elements that were on screen before the navigation made way for others. A route that shows no
// such thing (a router that keeps the view, one that dropped the navigation) is not taken as
// rendered: browser.mjs opens it again in a fresh document.
import { pageRefs } from './dom-refs.mjs';

/** Between two samples, and what one quiet sample counts for. */
const TICK_MS = 100;
/** Quiet that settles a route that has replaced the page before it. */
export const QUIET_MS = 1000;
/**
 * Quiet that settles a page nothing else speaks for: one that a document was loaded for (an app that
 * starts may compile its code, or wait on a timer, while nothing moves) and the one a sign-in ends on.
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

/** Follows a page's requests: how many new ones it made, which are unanswered, which it keeps open. */
export function trackRequests(page) {
  const open = new Map();
  let answered = new Set();
  let made = 0;
  page.on('request', (r) => {
    const type = r.resourceType();
    const key = `${r.method()} ${r.url()} ${r.postData() ?? ''}`;
    if (NOT_AWAITED.has(type) || answered.has(key)) return;
    made += 1;
    open.set(r, { at: Date.now(), type, key });
  });
  const ended = (r) => {
    if (open.has(r)) answered.add(open.get(r).key);
    open.delete(r);
  };
  page.on('requestfinished', ended);
  page.on('requestfailed', ended);
  return {
    /** A route is about to be opened: each request is new again. With a new document, none is awaited. */
    begin({ document }) {
      answered = new Set();
      if (document) open.clear();
    },
    state(heldOpenMs) {
      const waiting = [];
      const held = [];
      for (const [r, { at, type }] of open)
        (CODE.has(type) || Date.now() - at < heldOpenMs ? waiting : held).push({ method: r.method(), url: r.url() });
      return { made, waiting, held };
    },
  };
}

/**
 * Runs in the page (serialised by Playwright, so it uses nothing from this module): answers a
 * function that compares the elements of the body, open shadow roots included, with those of its last
 * call (same: like for like) and with those of its first (swapped: one is gone, another is there, and
 * not just in its place, as when a clock is drawn anew).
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
    const like = all.map((el) => `${el.localName} ${el.getAttribute('href') ?? el.getAttribute('src') ?? ''}`).join('\n');
    return { all, like };
  };
  const first = read();
  const known = new Set(first.all);
  let last = first.like;
  let swapped = false;
  return () => {
    const now = read();
    const same = now.like === last;
    last = now.like;
    if (!swapped && now.like !== first.like) {
      const current = new Set(now.all);
      swapped = first.all.some((el) => !current.has(el)) && now.all.some((el) => !known.has(el));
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
 * Waits until the page has settled. opts:
 *   requests   trackRequests(page)
 *   watch      watchElements(page), sampled before the navigation; by default one that starts here
 *   route, redact   as pageRefs takes them
 *   quietMs    how long the page has to be quiet
 *   deadline, budgetMs   when to give up (ms since the epoch), and the time that gave (for the message)
 *   mustRender   a page that is quiet but did not replace the one before it is waited for longer
 *   gaveUp()   true when such a page is not going to (the app put the URL back)
 * Answers {refs, rendered, held[]}: the page's references as they were all through the quiet time,
 * whether it replaced the page of the watch's first sample, and the requests it keeps open ({method,
 * url}, not redacted). Throws when the page has not settled by the deadline.
 */
export async function settle(page, opts) {
  const { requests, route, redact, quietMs = QUIET_ALONE_MS, deadline, budgetMs, mustRender = false, gaveUp = () => false } = opts;
  const watch = opts.watch ?? watchElements(page);
  const heldOpenMs = Math.min(HELD_OPEN_MS, budgetMs / 2);
  let why = 'it did not answer';
  let before = null;
  let quiet = 0;
  try {
    while (Date.now() < deadline) {
      const [elements, refs] = await within(Promise.all([watch.sample(), pageRefs(page, route, redact)]), deadline - Date.now());
      const { made, waiting, held } = requests.state(heldOpenMs);
      const now = `${made} ${JSON.stringify(refs)}`;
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
    void watch.dispose(); // not awaited: a page that hangs answers this no more than the rest
  }
  throw new Error(`the page did not settle in ${Math.round(budgetMs / 1000)} s: ${why}`);
}
