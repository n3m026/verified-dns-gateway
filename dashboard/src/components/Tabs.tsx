import type { KeyboardEvent, ReactNode } from "react";

export interface TabDef<T extends string> {
  id: T;
  label: string;
}

/** WAI-ARIA tabs: Left/Right/Home/End move between tabs, Tab moves into the panel. */
export function Tabs<T extends string>(props: { tabs: TabDef<T>[]; active: T; onChange: (id: T) => void }) {
  const { tabs, active, onChange } = props;

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = tabs.findIndex((t) => t.id === active);
    let next: number;
    if (e.key === "ArrowRight") next = (i + 1) % tabs.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = tabs.length - 1;
    else return;
    e.preventDefault();
    const target = tabs[next];
    if (!target) return;
    onChange(target.id);
    document.getElementById(`tab-${target.id}`)?.focus();
  };

  return (
    <div role="tablist" aria-label="Sections" className="tabs" onKeyDown={onKeyDown}>
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          id={`tab-${t.id}`}
          className="tab"
          aria-selected={t.id === active}
          aria-controls={`panel-${t.id}`}
          tabIndex={t.id === active ? 0 : -1}
          onClick={() => onChange(t.id)}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

/** Panels stay mounted while hidden so forms and wizards keep their state between tabs. */
export function TabPanel(props: { id: string; active: boolean; children: ReactNode }) {
  return (
    <div role="tabpanel" id={`panel-${props.id}`} aria-labelledby={`tab-${props.id}`} hidden={!props.active}>
      {props.children}
    </div>
  );
}
