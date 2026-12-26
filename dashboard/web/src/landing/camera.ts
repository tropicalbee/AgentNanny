import { useEffect, useState, type RefObject } from "react"

// Shared by every scene. Time (t) is the scroll position in hundredths of a screen height.
const clamp = (value: number) => Math.min(Math.max(value, 0), 1)
export const ramp = (value: number, from: number, to: number) => clamp((value - from) / (to - from))
export const ease = (x: number) => x * x * (3 - 2 * x)
export const mix = (a: number, b: number, x: number) => a + (b - a) * x
export const shown = (value: number) => value > 0 ? "visible" : "hidden"

// ground is how far below the horizon the ground lies one unit away; edge is where the road ends there, from its middle.
export type View = { w: number; h: number; vanishX: number; horizon: number; pan: number; ground: number; edge: number }
const ROAD_SLOPE = 4.2 // measured in the photo: the grass starts this much further out per pixel below the horizon

// The same numbers as .photo in landing.css: where the road meets the fog, on this screen.
export function useView(stage: RefObject<HTMLElement | null>) {
  const [view, setView] = useState<View>({ w: 1440, h: 900, vanishX: 720, horizon: 760, pan: 0, ground: 50, edge: 206 })
  useEffect(() => {
    const element = stage.current
    if (!element) return
    const measure = () => {
      const w = element.clientWidth, h = element.clientHeight
      const photo = Math.max(w * 1.1, h * 1.745)
      const right = w - (w * 0.042 - photo * 0.1287), ground = h * 0.055
      const horizon = h + photo * 0.05 - photo * 0.6255 * (1 - 0.767)
      setView({ w, h, vanishX: w / 2, horizon, pan: w / 2 - (right - photo * 0.502), ground, edge: ground * ROAD_SLOPE })
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    return () => observer.disconnect()
  }, [stage])
  return view
}
