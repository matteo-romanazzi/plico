// Which vaults are unlocked. A mock-up: no password is kept at all. The real
// ones belong on the Rust side, where they can be wiped on locking.

const IDLE_MINUTES = 5;

const open = new Set<string>();
let timer: number | undefined;
const listeners: (() => void)[] = [];

export const isUnlocked = (vault: string) => open.has(vault);

/** Runs `listener` whenever a vault is locked or unlocked. */
export function onSession(listener: () => void) {
  listeners.push(listener);
}

const changed = () => listeners.forEach((listener) => listener());

/** Locks everything after a while without clicks or typing. */
function wait() {
  clearTimeout(timer);
  timer = setTimeout(() => {
    open.clear();
    changed();
  }, IDLE_MINUTES * 60_000);
}
for (const event of ["pointerdown", "keydown"]) document.addEventListener(event, wait);

export function unlock(vault: string) {
  open.add(vault);
  wait();
  changed();
}

export function lock(vault: string) {
  if (open.delete(vault)) changed();
}
