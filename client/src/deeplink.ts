import { buildSearchParams, type UrlState } from "../../shared/deeplink";

export {
  buildSearchParams,
  defaultSortDir,
  parseUrlState,
  VALID_SORT_FIELDS,
  VALID_TABS,
  type SortDir,
  type SortField,
  type TabKey,
  type UrlState,
} from "../../shared/deeplink";

export function buildRelativeUrl(state: Partial<UrlState>, hash?: string): string {
  const qs = buildSearchParams(state).toString();
  const cleanHash = hash ? (hash.startsWith("#") ? hash : `#${hash}`) : "";
  return `${window.location.pathname}${qs ? `?${qs}` : ""}${cleanHash}`;
}

export function buildShareUrl(state: Partial<UrlState>, hash?: string): string {
  return `${window.location.origin}${buildRelativeUrl(state, hash)}`;
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch {
      return false;
    }
  }
}
