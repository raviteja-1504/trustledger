"use client";

import { createElement, useRef, useState, type CSSProperties } from "react";
import { canAnimate, useIsoLayoutEffect } from "./useMotion";

/** "80%" -> { prefix: "", n: 80, suffix: "%" }; "1,204" -> n 1204 with grouping; anything not number-shaped ("—", "Loading…") -> null. */
export function parseCountable(text: string): { prefix: string; n: number; decimals: number; grouped: boolean; suffix: string } | null {
  const m = /^(\D*?)(-?\d[\d,]*(?:\.\d+)?)(\D*)$/.exec(text.trim());
  if (!m) return null;
  const digits = m[2].replace(/,/g, "");
  const n = Number(digits);
  if (!Number.isFinite(n)) return null;
  return { prefix: m[1], n, decimals: digits.includes(".") ? digits.length - digits.indexOf(".") - 1 : 0, grouped: m[2].includes(","), suffix: m[3] };
}

function format(p: NonNullable<ReturnType<typeof parseCountable>>, value: number): string {
  const body = p.grouped
    ? value.toLocaleString("en-US", { minimumFractionDigits: p.decimals, maximumFractionDigits: p.decimals })
    : value.toFixed(p.decimals);
  return `${p.prefix}${body}${p.suffix}`;
}

const easeOutExpo = (t: number) => (t >= 1 ? 1 : 1 - Math.pow(2, -10 * t));

/**
 * A number that counts up to its value. The element always holds the real, final text for the server render, for tests, for
 * reduced-motion and for anything that is not number-shaped; the count-up only runs in a browser that allows motion, and ends on the exact text.
 */
export default function CountUp({ value, duration = 900, className, style, as = "span" }: {
  value: string | number; duration?: number; className?: string; style?: CSSProperties; as?: string;
}) {
  const text = String(value);
  const [shown, setShown] = useState(text);
  const previous = useRef<number | null>(null);

  useIsoLayoutEffect(() => {
    const parsed = parseCountable(text);
    if (!parsed || !canAnimate()) { previous.current = parsed?.n ?? null; setShown(text); return; }
    const from = previous.current ?? 0;
    previous.current = parsed.n;
    if (from === parsed.n) { setShown(text); return; }
    setShown(format(parsed, from));
    let frame = 0;
    const t0 = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - t0) / duration);
      if (t >= 1) { setShown(text); return; }
      setShown(format(parsed, from + (parsed.n - from) * easeOutExpo(t)));
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => { cancelAnimationFrame(frame); setShown(text); };
  }, [text, duration]);

  return createElement(as, { className, style }, shown);
}
