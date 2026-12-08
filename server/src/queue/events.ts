type EventListener = (event: { type: "queue" | "runs"; ts: number }) => void;

const listeners = new Set<EventListener>();

export function subscribeEvents(fn: EventListener): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function emitEvent(type: "queue" | "runs"): void {
  const payload = { type, ts: Date.now() };
  for (const fn of listeners) {
    try {
      fn(payload);
    } catch { /* ignore dead stream */ }
  }
}
