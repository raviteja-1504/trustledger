import type { PointerEvent } from "react";
import { canAnimate } from "./useMotion";

/** How far a card tips toward the cursor, in degrees at the very edge. */
const MAX_TILT_DEG = 9;

/**
 * Pointer handler for a `.tl-spot` card: hands the cursor's position inside the card to the CSS (`--mx`, `--my`), which draws the soft glow and
 * the lit border edge around it. A card marked `data-tilt` also tips toward the cursor in 3D (`--rx`, `--ry`). Touch input is ignored (no hover
 * on a phone), and so is the tilt wherever motion is not allowed.
 */
export function spotlightMove(e: PointerEvent<HTMLElement>): void {
  if (e.pointerType === "touch") return;
  const el = e.currentTarget;
  const r = el.getBoundingClientRect();
  const x = e.clientX - r.left, y = e.clientY - r.top;
  el.style.setProperty("--mx", `${x}px`);
  el.style.setProperty("--my", `${y}px`);
  if (el.dataset.tilt !== undefined && r.width > 0 && r.height > 0 && canAnimate()) {
    el.style.setProperty("--ry", `${((x / r.width - 0.5) * 2 * MAX_TILT_DEG).toFixed(2)}deg`);
    el.style.setProperty("--rx", `${(-(y / r.height - 0.5) * 2 * MAX_TILT_DEG).toFixed(2)}deg`);
  }
}

/** Pointer left the card: settle the tilt flat again (the glow fades by itself). */
export function spotlightLeave(e: PointerEvent<HTMLElement>): void {
  const el = e.currentTarget;
  el.style.setProperty("--rx", "0deg");
  el.style.setProperty("--ry", "0deg");
}
