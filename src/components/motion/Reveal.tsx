"use client";

import { useRef, type CSSProperties, type ReactNode, type RefObject } from "react";
import { canAnimate, useIsoLayoutEffect } from "./useMotion";

/**
 * Rises into place the first time the element scrolls into view. The content is in the page, visible, from the server render; the hidden
 * "waiting" state is applied only in a browser that allows motion and only before first paint, so nothing is ever stuck invisible.
 * Use it on an element that must stay a direct child of its parent (a grid cell); otherwise wrap it in <Reveal>.
 */
export function useReveal(ref: RefObject<HTMLElement>): void {
  useIsoLayoutEffect(() => {
    const el = ref.current;
    if (!el || !canAnimate() || typeof IntersectionObserver === "undefined") return;
    el.dataset.reveal = "pending";
    const io = new IntersectionObserver(entries => {
      if (entries.some(e => e.isIntersecting)) { el.dataset.reveal = "in"; io.disconnect(); }
    }, { threshold: 0.08, rootMargin: "0px 0px -6% 0px" });
    io.observe(el);
    return () => { io.disconnect(); delete el.dataset.reveal; };
  }, [ref]);
}

/** The stagger position a sibling takes: 70 ms per step (CSS reads it as --i). */
export const stagger = (index: number): CSSProperties => ({ "--i": index } as CSSProperties);

export default function Reveal({ children, index = 0, className, id }: { children: ReactNode; index?: number; className?: string; id?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useReveal(ref);
  return <div ref={ref} id={id} className={className} style={stagger(index)}>{children}</div>;
}
