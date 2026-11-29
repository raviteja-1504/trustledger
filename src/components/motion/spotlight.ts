import type { PointerEvent } from "react";

/**
 * Pointer handler for a `.tl-spot` card: hands the cursor's position inside the card to the CSS (`--mx`, `--my`), which draws the soft glow and
 * the lit border edge around it. Touch input is ignored (no hover on a phone).
 */
export function spotlightMove(e: PointerEvent<HTMLElement>): void {
  if (e.pointerType === "touch") return;
  const el = e.currentTarget;
  const r = el.getBoundingClientRect();
  el.style.setProperty("--mx", `${e.clientX - r.left}px`);
  el.style.setProperty("--my", `${e.clientY - r.top}px`);
}
