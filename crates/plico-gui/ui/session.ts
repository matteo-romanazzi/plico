// Which folders are unlocked. The passwords of real ones are in `keys.ts`; the
// made-up ones keep none.

const IDLE_MINUTES = 5;

const open = new Set<string>();
let timer: number | undefined;
/** When the folders lock if nothing is done until then. */
let until = 0;
const listeners: (() => void)[] = [];

export const isUnlocked = (vault: string) => open.has(vault);

/** Seconds until what is unlocked locks by itself, if anything is. */
export const secondsLeft = () =>
  open.size === 0 ? undefined : Math.max(0, Math.ceil((until - Date.now()) / 1000));

/** Runs `listener` whenever a vault is locked or unlocked. */
export function onSession(listener: () => void) {
  listeners.push(listener);
}

const changed = () => listeners.forEach((listener) => listener());

/** Locks everything after a while without clicks or typing. */
function wait() {
  clearTimeout(timer);
  until = Date.now() + IDLE_MINUTES * 60_000;
  timer = setTimeout(() => {
    open.clear();
    changed();
  }, IDLE_MINUTES * 60_000);
}
for (const event of ["pointerdown", "keydown", "wheel"]) document.addEventListener(event, wait);

export function unlock(vault: string) {
  open.add(vault);
  wait();
  changed();
}

export function lock(vault: string) {
  if (open.delete(vault)) changed();
}
