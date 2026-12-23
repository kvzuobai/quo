import type { CSSProperties } from "react";

/**
 * AffectUI-inspired Number Ticker (Odometer-style rolling digits).
 * Pure CSS transform (GPU-composited), zero external animation libs,
 * respects prefers-reduced-motion, tabular-nums monospace alignment.
 */
export function OdometerBalance({
  value,
  className = "",
}: {
  value: string;
  className?: string;
}) {
  return (
    <span className={`odo-wrap ${className}`} aria-label={value}>
      {value.split("").map((ch, idx) => {
        if (ch >= "0" && ch <= "9") {
          const digit = Number(ch);
          return (
            <span key={`${idx}-d`} className="odo-col" aria-hidden="true">
              <span
                className="odo-track"
                style={{ "--odo-digit": digit } as CSSProperties}
              >
                <span>0</span>
                <span>1</span>
                <span>2</span>
                <span>3</span>
                <span>4</span>
                <span>5</span>
                <span>6</span>
                <span>7</span>
                <span>8</span>
                <span>9</span>
              </span>
            </span>
          );
        }
        return (
          <span key={`${idx}-c`} className="odo-char" aria-hidden="true">
            {ch}
          </span>
        );
      })}
    </span>
  );
}

/**
 * AffectUI-inspired Shimmer Text for active cryptographic / RPC states.
 */
export function ShimmerText({
  children,
  className = "",
}: {
  children: string;
  className?: string;
}) {
  return <span className={`affect-shimmer-text ${className}`}>{children}</span>;
}

/**
 * AffectUI-inspired Thinking Loader (8-ray geometric spinner + shimmering phase label).
 */
export function PhaseWorkingPill({
  label,
  stepText,
  progress,
}: {
  label: string;
  stepText: string;
  progress: number;
}) {
  return (
    <div className="sign-stage affect-phase-card" role="status" aria-live="polite">
      <div className="sign-stage-head">
        <span className="affect-phase-left">
          <svg
            className="affect-eight-ray"
            width="14"
            height="14"
            viewBox="0 0 16 16"
            fill="none"
            aria-hidden="true"
          >
            {[0, 45, 90, 135, 180, 225, 270, 315].map((deg, i) => (
              <line
                key={deg}
                x1="8"
                y1="1.5"
                x2="8"
                y2="4.5"
                stroke="currentColor"
                strokeWidth="1.5"
                strokeLinecap="square"
                transform={`rotate(${deg} 8 8)`}
                style={{ opacity: 0.22 + ((i + 1) / 8) * 0.78 }}
              />
            ))}
          </svg>
          <ShimmerText>{label}</ShimmerText>
        </span>
        <span className="sign-step mono">{stepText}</span>
      </div>
      <div className="sign-track">
        <div
          className="sign-fill"
          style={{ transform: `scaleX(${Math.max(0, Math.min(1, progress))})` }}
        />
      </div>
    </div>
  );
}

/**
 * AffectUI-inspired Progress Tracker for 3-Layer Protection with self-drawing SVG ticks.
 */
export function ProtectionProgressBar({
  layers,
}: {
  layers: { label: string; active: boolean }[];
}) {
  const activeCount = layers.filter((l) => l.active).length;
  const ratio = layers.length > 0 ? activeCount / layers.length : 0;

  return (
    <div className="affect-tracker" aria-label={`Protection ${activeCount} of ${layers.length}`}>
      <div className="affect-tracker-track">
        <div
          className="affect-tracker-fill"
          style={{ transform: `scaleX(${ratio})` }}
        />
      </div>
      <div className="affect-tracker-steps">
        {layers.map((layer) => (
          <div
            key={layer.label}
            className={`affect-tracker-step ${layer.active ? "done" : ""}`}
          >
            <span className="affect-tick-box" aria-hidden="true">
              {layer.active && (
                <svg
                  className="affect-tick-svg"
                  width="10"
                  height="10"
                  viewBox="0 0 12 12"
                  fill="none"
                >
                  <path
                    d="M2.2 6.3L4.8 8.8L9.8 3.2"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="square"
                    strokeLinejoin="miter"
                  />
                </svg>
              )}
            </span>
            <span>{layer.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
