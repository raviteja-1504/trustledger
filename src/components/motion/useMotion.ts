import { useEffect, useLayoutEffect } from "react";

/** useLayoutEffect in the browser (changes land before first paint, so nothing flashes), useEffect where there is no DOM (server render). */
export const useIsoLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;

/**
 * May this page move? False for people who asked their system for reduced motion, and wherever the browser APIs motion needs are
 * missing (server render, tests): content is then simply shown in its final state, never hidden waiting for an animation.
 */
export function canAnimate(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function" || typeof window.requestAnimationFrame !== "function") return false;
  try { return !window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch { return false; }
}
