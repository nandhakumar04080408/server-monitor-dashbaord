// "Ask about this" buttons: open the chat pane on the page the question is about and send it there.
let pending: { question: string; path: string; at: number } | null = null;
const listeners = new Set<(path: string | null) => void>();

/** `path`: the page the question is about (the chat follows the page); none = the page that is open. */
export function askAi(question: string, path?: string) {
  pending = { question, path: path ?? "", at: Date.now() };
  listeners.forEach((l) => l(path ?? null));
}
export function onAsk(f: (path: string | null) => void) { listeners.add(f); return () => { listeners.delete(f); }; }
/** The question waiting for this page, once. */
export function takeAsk(pathname: string): string | null {
  if (pending && Date.now() - pending.at > 60_000) pending = null;   // asked while another answer was running: not sent later by surprise
  if (!pending || (pending.path && pending.path.split("?")[0] !== pathname)) return null;
  const q = pending.question;
  pending = null;
  return q;
}
