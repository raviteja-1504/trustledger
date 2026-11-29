"use client";

import { useRef, type CSSProperties, type ReactNode, type RefObject } from "react";
import { canAnimate, useIsoLayoutEffect } from "./useMotion";

/**
 * Rises into place whenever the element scrolls into view, and re-arms when it leaves, so it plays again the next time you come back to it.
 * The content is in the page, visible, from the server render; the hidden "waiting" state is applied only in a browser that allows motion
 * and only before first paint, so nothing is ever stuck invisible. Pass `{ once: true }` to play only the first time.
 * Use the hook on an element that must stay a direct child of its parent (a grid cell); otherwise wrap it in <Reveal>.
 */
export function useReveal(ref: RefObject<HTMLElement>, opts: { once?: boolean } = {}): void {
  const once = !!opts.once;
  useIsoLayoutEffect(() => {
    const el = ref.current;
    if (!el || !canAnimate() || typeof IntersectionObserver === "undefined") return;
    el.dataset.reveal = "pending";
    const io = new IntersectionObserver(entries => {
      for (const e of entries) {
        if (e.isIntersecting) {
          el.dataset.reveal = "in";
          if (once) io.disconnect();
        } else if (!once) {
          el.dataset.reveal = "pending";   // fully out of view: ready to play again on the way back
        }
      }
    }, { threshold: 0.08, rootMargin: "0px 0px -6% 0px" });
    io.observe(el);
    return () => { io.disconnect(); delete el.dataset.reveal; };
  }, [ref, once]);
}

/** The stagger position a sibling takes: 70 ms per step (CSS reads it as --i). */
export const stagger = (index: number): CSSProperties => ({ "--i": index } as CSSProperties);

export default function Reveal({ children, index = 0, className, id, once }: { children: ReactNode; index?: number; className?: string; id?: string; once?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useReveal(ref, { once });
  return <div ref={ref} id={id} className={className} style={stagger(index)}>{children}</div>;
}
