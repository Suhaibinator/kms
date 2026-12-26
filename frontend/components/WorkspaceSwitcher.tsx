import { Combobox } from "@base-ui/react/combobox";
import { Boxes, Check, ChevronsUpDown, Search } from "lucide-react";
import { useMemo } from "react";
import { useNamespaces } from "@/lib/hooks";
import type { NamespaceRef, WorkspaceRef } from "@/lib/links";
import { isProductionEnvironment } from "@/lib/readiness";

function sameWorkspace(a: NamespaceRef, b: NamespaceRef) {
  return a.app === b.app && a.env === b.env;
}

function Environment({ env }: { env: string }) {
  return (
    <span
      className={isProductionEnvironment(env) ? "text-(--warning-fg)" : "text-muted-foreground"}
    >
      {env}
    </span>
  );
}

export function WorkspaceSwitcher({
  current,
  onSwitch,
}: {
  current: WorkspaceRef | null;
  onSwitch: (next: NamespaceRef) => void;
}) {
  const { namespaces, loading, error, reload } = useNamespaces();
  const items = useMemo(
    () =>
      namespaces
        .map(({ app, env }) => ({ app, env }))
        .sort(
          (a, b) =>
            Number(b.app === current?.app) - Number(a.app === current?.app) ||
            a.app.localeCompare(b.app) ||
            a.env.localeCompare(b.env),
        ),
    [namespaces, current?.app],
  );
  const selected = items.find(({ app, env }) => app === current?.app && env === current.env);
  if (!items.length && !loading && error) {
    return (
      <button
        type="button"
        className="mx-2 mt-3 rounded-md border p-2 text-sm hover:bg-accent"
        onClick={reload}
      >
        Retry loading workspaces
      </button>
    );
  }
  const title = current?.app ?? "Choose workspace";
  const subtitle = !items.length
    ? loading
      ? "Loading…"
      : "No environments"
    : (current?.env ?? (current ? "Choose environment" : "App and environment"));

  return (
    <Combobox.Root
      items={items}
      value={selected ?? null}
      isItemEqualToValue={sameWorkspace}
      itemToStringLabel={({ app, env }) => `${app} ${env}`}
      itemToStringValue={({ app, env }) => JSON.stringify([app, env])}
      autoHighlight
      disabled={!items.length}
      onValueChange={(next) => {
        if (next) onSwitch(next);
      }}
    >
      <Combobox.Trigger
        aria-label={`Switch workspace, ${title}, ${subtitle}`}
        className="mx-2 mt-3 flex shrink-0 cursor-pointer items-center gap-2 rounded-lg border bg-background px-2 py-2 text-left hover:border-primary/50 focus-visible:ring-2 focus-visible:ring-ring aria-expanded:border-primary disabled:cursor-default"
      >
        <span className="grid size-8 shrink-0 place-items-center rounded-md bg-primary/10 text-primary">
          <Boxes size={18} aria-hidden />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm font-semibold">{title}</span>
          <span className="block truncate text-xs">
            <Environment env={subtitle} />
          </span>
        </span>
        <ChevronsUpDown size={16} className="shrink-0 text-muted-foreground" aria-hidden />
      </Combobox.Trigger>
      <Combobox.Portal>
        <Combobox.Positioner align="start" sideOffset={6} className="z-50">
          <Combobox.Popup
            aria-label="Workspaces"
            className="flex max-h-[min(24rem,var(--available-height))] w-[min(20rem,var(--available-width))] flex-col overflow-hidden rounded-lg border bg-popover text-sm text-popover-foreground shadow-lg"
          >
            <div className="flex shrink-0 items-center gap-2 border-b px-3">
              <Search size={16} aria-hidden className="text-muted-foreground" />
              <Combobox.Input
                aria-label="Find workspace"
                placeholder="Find app or environment…"
                className="h-11 min-w-0 flex-1 bg-transparent outline-none max-md:text-base"
              />
            </div>
            <Combobox.Empty className="p-4 text-center text-muted-foreground">
              No matching workspaces
            </Combobox.Empty>
            <Combobox.List className="min-h-0 overflow-y-auto p-1">
              {({ app, env }: NamespaceRef) => (
                <Combobox.Item
                  key={JSON.stringify([app, env])}
                  value={{ app, env }}
                  className="flex min-h-10 cursor-pointer items-center gap-2 rounded-md px-2 py-2 outline-none aria-selected:bg-primary/10 data-highlighted:bg-accent max-md:min-h-11"
                >
                  <span className="min-w-0 flex-1 font-medium wrap-anywhere">{app}</span>
                  <span className="max-w-1/2 rounded bg-muted px-1.5 py-0.5 text-xs wrap-anywhere">
                    <Environment env={env} />
                  </span>
                  <span className="size-4 shrink-0 text-primary">
                    <Combobox.ItemIndicator>
                      <Check size={16} aria-hidden />
                    </Combobox.ItemIndicator>
                  </span>
                </Combobox.Item>
              )}
            </Combobox.List>
          </Combobox.Popup>
        </Combobox.Positioner>
      </Combobox.Portal>
    </Combobox.Root>
  );
}
