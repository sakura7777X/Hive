/**
 * Development only: flip the sample data between the normal demo, the realistic worst case,
 * no devices, one device (break-ui) and two other days on the network, and between the app and the two screens before it
 * (web login, desktop first run) and the compact app. Kept plain on purpose — it is not part of the design.
 */
const STATES = [
  ["demo", "Demo data"],
  ["worst", "Worst case"],
  ["empty", "Empty"],
  ["one", "One"],
  ["direct", "All direct"],
  ["fallback", "Fallback on"],
] as const;

const SCREENS = [
  [null, "App"],
  ["login", "Login"],
  ["enroll", "Enroll"],
  ["compact", "Compact"],
] as const;

const track = {
  display: "flex",
  gap: 2,
  padding: 3,
  borderRadius: 999,
  background: "#d4d4d8",
} as const;

function segment(active: boolean) {
  return {
    padding: "4px 10px",
    borderRadius: 999,
    color: "#18181b",
    textDecoration: "none",
    background: active ? "#fff" : "transparent",
  } as const;
}

function href(demo: string, screen: string | null) {
  return `?demo=${demo}${screen ? `&screen=${screen}` : ""}${screen ? "" : location.hash}`;
}

export function DevDataSwitch({ current, screen }: { current: string; screen: string | null }) {
  return (
    <div
      style={{
        position: "fixed",
        bottom: 12,
        left: "50%",
        transform: "translateX(-50%)",
        zIndex: 9999,
        display: "flex",
        flexWrap: "wrap",
        justifyContent: "center",
        gap: 6,
        width: "max-content",
        maxWidth: "calc(100vw - 16px)",
        font: "12px system-ui, sans-serif",
      }}
    >
      <div style={track}>
        {STATES.map(([key, label]) => (
          <a key={key} href={href(key, screen)} style={segment(current === key)}>
            {label}
          </a>
        ))}
      </div>
      <div style={track}>
        {SCREENS.map(([key, label]) => (
          <a key={label} href={href(current, key)} style={segment(screen === key)}>
            {label}
          </a>
        ))}
      </div>
    </div>
  );
}
