import { useCallback, useEffect, useRef, useState } from "react";
import { useQueryParams } from "./hooks";
import { SEARCH_DEBOUNCE_MS } from "./key-search";
import type { NamespaceRef } from "./links";
import { useRestoreWorkspace } from "./navigation-namespace";
import { useQueryReplace } from "./url";

function scope(ns: NamespaceRef, query: string): string {
  return JSON.stringify([ns.env, ns.app, query]);
}

/** Share URL, picker and search draft handling between the two key lists. */
export function useNamespaceSearch(pathname: "/parameters" | "/secrets", onApply?: () => void) {
  const { values, ready } = useQueryParams(["env", "app", "q", "key_prefix"]);
  const restoring = useRestoreWorkspace(pathname);
  const replaceQuery = useQueryReplace(pathname);
  const [ns, setNs] = useState<NamespaceRef>({ env: "", app: "" });
  const [searchInput, setSearchInput] = useState("");
  const [query, setQuery] = useState("");
  const [seeded, setSeeded] = useState(false);
  const applied = useRef<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const cancelDraft = useCallback(() => {
    if (timer.current !== null) clearTimeout(timer.current);
    timer.current = null;
  }, []);
  useEffect(() => cancelDraft, [cancelDraft]);

  useEffect(() => {
    if (!ready) return;
    setSeeded(true);
    const next = { env: values.env ?? "", app: values.app ?? "" };
    const q = values.q ?? values.key_prefix ?? "";
    const incoming = scope(next, q);
    // An acknowledgement of our own replace may arrive after the next
    // keystroke. Only external navigation supersedes a pending draft.
    if (applied.current === incoming) return;
    cancelDraft();
    applied.current = incoming;
    setNs((current) => (current.env === next.env && current.app === next.app ? current : next));
    setSearchInput(q);
    setQuery(q);
  }, [ready, values, cancelDraft]);

  function apply(next: NamespaceRef, q: string) {
    cancelDraft();
    applied.current = scope(next, q);
    setNs(next);
    setQuery(q);
    onApply?.();
    // Carry the full selection even when the previous replace hasn't settled.
    void replaceQuery({ env: next.env, app: next.app, q, key_prefix: "" });
  }

  function onSelectNamespace(next: NamespaceRef) {
    // Commit both changes together so a timer cannot restore the old namespace.
    apply(next, searchInput.trim());
  }

  function onSearchChange(value: string) {
    cancelDraft();
    setSearchInput(value);
    timer.current = setTimeout(() => apply(ns, value.trim()), SEARCH_DEBOUNCE_MS);
  }

  function clearSearch() {
    setSearchInput("");
    apply(ns, "");
  }

  const awaitingDeepLink =
    restoring ||
    (!seeded && (!ready || !!values.env || !!values.app || !!values.q || !!values.key_prefix));

  return {
    ns,
    searchInput,
    query,
    onSelectNamespace,
    onSearchChange,
    clearSearch,
    awaitingDeepLink,
  };
}
