/**
 * Development only: flip the sample data between the normal demo, the realistic worst case,
 * no devices and one device (break-ui). Kept plain on purpose — it is not part of the design.
 */
const STATES = [
  ["demo", "Demo data"],
  ["worst", "Worst case"],
  ["empty", "Empty"],
  ["one", "One"],
] as const;

export function DevDataSwitch({ current }: { current: string }) {
  return (
    <div
      style={{
        position: "fixed",
        bottom: 12,
        left: "50%",
        transform: "translateX(-50%)",
        zIndex: 9999,
        display: "flex",
        gap: 2,
        padding: 3,
        borderRadius: 999,
        background: "#d4d4d8",
        font: "12px system-ui, sans-serif",
      }}
    >
      {STATES.map(([key, label]) => (
        <a
          key={key}
          href={`?demo=${key}${location.hash}`}
          style={{
            padding: "4px 10px",
            borderRadius: 999,
            color: "#18181b",
            textDecoration: "none",
            background: current === key ? "#fff" : "transparent",
          }}
        >
          {label}
        </a>
      ))}
    </div>
  );
}
