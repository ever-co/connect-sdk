// When a page of the browser walk is ready to be read. A page has settled once it has been quiet for
// a while: it showed nothing it had not shown before (the elements of every frame, the URLs they
// point at), and no request is unanswered or was made for the first time. So text, classes and styles
// may change, an animation may go round and a poll may go on, but a page that keeps showing or asking
// for something new has not settled.
//
// Quiet is counted in samples the page itself answered, not in time that passed: a page that gets
// little processor time answers late, so it is given longer.
//
// A route opened inside the document already loaded (hash routing) has to show more than quiet: the
// page of the route before is quiet too, for as long as the new one is on its way. It has rendered
// once elements that were on screen before the navigation made way for others, and it does not look
// like the page before ever did (which may have an animation of its own). A route that shows no such
// thing (a router that keeps the view, one that dropped the navigation) is not taken as
// rendered: browser.mjs opens it again in a fresh document.
import { pageRefs } from './dom-refs.mjs';

/** Between two samples, and what one quiet sample counts for. */
const TICK_MS = 100;
/**
 * Quiet that settles a page. An app may compile code or wait on a timer while nothing moves: on a
 * real product, one route in 56 went on to another page after more than a second of quiet.
 */
const QUIET_MS = 2000;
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
 * function that looks at the elements of the body, open shadow roots included, and tells what they
 * look like (a number), whether it saw them like this before (known), and whether elements of its
 * first look made way for others (swapped; not just for their like, as when a clock is drawn anew).
 */
function elementProbe() {
  const look = () => {
    const all = [];
    const visit = (root) => {
      for (const el of root.querySelectorAll('*')) {
        all.push(el);
        if (el.shadowRoot) visit(el.shadowRoot);
      }
    };
    visit(document.body ?? document);
    // What it looks like, kept as a number: a big page may go through many states.
    let like = all.length;
    for (const el of all)
      for (const c of `${el.localName} ${el.getAttribute('href') ?? el.getAttribute('src') ?? ''}\n`)
        like = (Math.imul(like, 33) ^ c.charCodeAt(0)) >>> 0;
    return { all, like };
  };
  const first = look();
  const before = new Set(first.all);
  const seen = new Set([first.like]);
  return () => {
    const { all, like } = look();
    const known = seen.has(like);
    seen.add(like);
    const swapped = like !== first.like && first.all.some((el) => !el.isConnected) && all.some((el) => !before.has(el));
    return { like, known, swapped };
  };
}

/** Per page: what its main frame looked like while last watched, the looks of the page before left out. */
const looks = new WeakMap();

/**
 * Watches the elements of every frame of a page from its first sample on. `loaded`: a document was
 * just loaded, so what the page looked like before is of no use.
 */
export function watchElements(page, { loaded = false } = {}) {
  const probes = new Map();
  const old = (loaded ? undefined : looks.get(page)) ?? new Set();
  const own = new Set();
  looks.set(page, own);
  let reloaded = false;
  let swapped = false;
  const lookOfMain = (seen) => {
    swapped = reloaded || (seen.swapped && !old.has(seen.like));
    if (!old.has(seen.like)) own.add(seen.like);
  };
  const look = async (frame) => {
    const main = frame === page.mainFrame();
    const probe = probes.get(frame);
    try {
      if (probe?.handle) {
        const seen = await probe.handle.evaluate((sample) => sample());
        if (main) lookOfMain(seen);
        return seen.known;
      }
      probes.set(frame, { handle: await frame.evaluateHandle(elementProbe) });
      return false;
    } catch {
      // Another document loaded in the frame, or it went away. An inner frame that stays unreadable
      // is quiet (there is nothing in it to read either); the page itself never is.
      if (main && probe?.handle) reloaded = true;
      probes.set(frame, { handle: null });
      return !main && probe !== undefined && probe.handle === null;
    }
  };
  return {
    /** {known, swapped}: every frame looks like it did before; the page of the first sample is gone. */
    async sample() {
      const known = await Promise.all(page.frames().map(look));
      return { known: known.every(Boolean), swapped };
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

/** Counts for how long a page showed and asked for nothing new, and gathers its references in that time. */
function quietTime(redact) {
  const seen = new Set();
  let asked = null;
  let quiet = 0;
  let refs = new Map();
  let why = 'it did not answer';
  return {
    /** Takes one sample; answers the quiet time so far (ms). */
    add({ known, found, made, waiting }) {
      const links = JSON.stringify(found);
      const still = known && seen.has(links) && made === asked && waiting.length === 0;
      seen.add(links);
      asked = made;
      quiet = still ? quiet + TICK_MS : 0;
      if (!still) refs = new Map();
      for (const r of found) refs.set(JSON.stringify(r), r);
      if (waiting.length > 0) why = `${waiting.length} request(s) unanswered, for example ${waiting[0].method} ${redact(waiting[0].url)}`;
      else if (!still) why = 'new elements, links or requests kept coming';
      return quiet;
    },
    refs: () => [...refs.values()],
    /** What was last in the way of it. */
    why: () => why,
  };
}

/**
 * Waits until the page has settled. opts:
 *   requests   trackRequests(page)
 *   watch      watchElements(page), sampled before a navigation inside the document; by default one
 *              that starts here, for a document just loaded
 *   route, redact   as pageRefs takes them
 *   deadline, budgetMs   when to give up (ms since the epoch), and the time that gave (for the message)
 *   toRender() true while the page is still to replace the one of the watch's first sample: a quiet
 *              page that has not done so is waited for longer
 * Answers {refs, rendered, held[]}: every reference the page had in the quiet time, whether it
 * replaced the page of the watch's first sample, and the requests it keeps open ({method, url}, not
 * redacted). Throws when the page has not settled by the deadline.
 */
export async function settle(page, opts) {
  const { requests, route, redact, deadline, budgetMs, toRender = () => false } = opts;
  const { watch = watchElements(page, { loaded: true }) } = opts;
  const heldOpenMs = Math.min(HELD_OPEN_MS, budgetMs / 2);
  const time = quietTime(redact);
  try {
    while (Date.now() < deadline) {
      const sample = Promise.all([watch.sample(), pageRefs(page, route, redact)]);
      const [{ known, swapped }, found] = await within(sample, deadline - Date.now());
      const { made, waiting, held } = requests.state(heldOpenMs);
      const quiet = time.add({ known, found, made, waiting });
      const enough = !swapped && toRender() ? NOT_RENDERED_MS : QUIET_MS;
      if (quiet >= enough) return { refs: time.refs(), rendered: swapped, held };
      await page.waitForTimeout(TICK_MS);
    }
  } catch (error) {
    if (Date.now() < deadline) throw error;
  } finally {
    void watch.dispose(); // not awaited: a page that hangs answers this no more than the rest
  }
  throw new Error(`the page did not settle in ${Math.round(budgetMs / 1000)} s: ${time.why()}`);
}
