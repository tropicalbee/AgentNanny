import { useEffect, useMemo, useRef, useState } from "react"
import type { Glass as GlassData } from "@/data"

// Draws the traffic as light behind ribbed glass: one rib per step, taller and brighter with more messages,
// red where something was blocked. Plain pixels on the CPU, no WebGL.
function paint(canvas: HTMLCanvasElement, steps: GlassData["steps"], fade: number) {
  const box = canvas.getBoundingClientRect()
  const scale = Math.min(window.devicePixelRatio, 1.5)
  const w = Math.round(box.width * scale)
  const h = Math.round(box.height * scale)
  const pen = w && h ? canvas.getContext("2d", { willReadFrequently: true }) : null
  if (!pen) return
  canvas.width = w
  canvas.height = h
  const image = pen.createImageData(w, h)
  const px = image.data
  const last = steps.length - 1
  const rib = w / steps.length
  // Neighbours are mixed in and small numbers lifted, so a few messages glow instead of flickering. The label has the exact number.
  const near = steps.map((_, n) => [1, 4, 6, 4, 1].reduce((sum, weight, k) => sum + weight * (steps[n + k - 2]?.messages ?? 0), 0))
  const most = Math.max(1, ...near)
  const glow = near.map((value) => (value / most) ** 0.7)
  const level = (x: number) => {
    const at = Math.max(0, Math.min(last, x / rib - 0.5))
    const i = Math.floor(at)
    const t = at - i
    const s = t * t * (3 - 2 * t)
    return glow[i] * (1 - s) + glow[Math.min(last, i + 1)] * s
  }
  const reds = steps.flatMap((step, n) => step.blocked ? [(n + 0.5) * rib] : [])

  for (let x = 0; x < w; x++) {
    const u = (x % rib) / rib * 2 - 1
    // Each rib is a small lens: it shows a wider, mirrored slice of the light behind it.
    const seen = x - u * rib * 1.9
    const amount = level(seen)
    const tall = h * (0.2 + 0.46 * amount)
    const power = 0.34 + 0.66 * amount
    const side = Math.min(1, x / (rib * fade)) ** 1.5
    let red = 0
    for (const at of reds) red += Math.exp(-(((seen - at) / (rib * 0.8)) ** 2))
    red = Math.min(1, red)
    const lens = 0.5 + 0.5 * Math.cos(u * 1.75)
    const seam = 0.8 * Math.abs(u) ** 9
    const shine = Math.exp(-(((u + 0.45) / 0.13) ** 2)) * 0.22
    for (let y = 0; y < h; y++) {
      const up = h - y
      const edge = 1 - seam * Math.min(1, up / (h * 0.25)) * (0.4 + 0.6 * side)
      const beam = power * Math.exp(-(Math.max(0, up / tall - 0.4) ** 2) * 2.6)
        * Math.min(1, Math.max(0, up / h - 0.13) / 0.22) ** 1.3 * side
      const heat = 0.92 * red * Math.exp(-(((up - h * 0.37) / (h * 0.115)) ** 2))
      const cool = beam * (1 - heat * 0.8) * lens
      const hot = heat * lens
      const gleam = shine * (beam * 0.9 + heat * 0.5 + 0.05)
      const grain = (Math.random() - 0.5) * 5
      const k = (y * w + x) * 4
      px[k] = (9 + cool * 112 + hot * 236 + gleam * 190) * edge + grain
      px[k + 1] = (11 + cool * 178 + hot * 78 + gleam * 205) * edge + grain
      px[k + 2] = (12 + cool * 192 + hot * 56 + gleam * 212) * edge + grain
      px[k + 3] = 255
    }
  }
  pen.putImageData(image, 0, 0)
}

export function Glass({ data, label, fade, describe, onPick }: {
  data: GlassData; label: string; fade: number
  describe?: (step: number) => string; onPick?: (step: number) => void
}) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const [tip, setTip] = useState<{ x: number; y: number; step: number }>()
  // The data arrives every two seconds; the picture is redrawn only when a number changed.
  const key = JSON.stringify(data.steps)
  const steps = useMemo(() => JSON.parse(key) as GlassData["steps"], [key])

  useEffect(() => {
    const node = canvas.current
    if (!node) return
    let settle: ReturnType<typeof setTimeout>
    const observer = new ResizeObserver(() => {
      clearTimeout(settle)
      settle = setTimeout(() => paint(node, steps, fade), 60)
    })
    paint(node, steps, fade)
    observer.observe(node)
    return () => { observer.disconnect(); clearTimeout(settle) }
  }, [steps, fade])

  function locate(event: { clientX: number; clientY: number }) {
    const box = canvas.current!.getBoundingClientRect()
    const step = Math.max(0, Math.min(steps.length - 1, Math.floor((event.clientX - box.x) / box.width * steps.length)))
    return { x: Math.max(100, Math.min(box.width - 100, event.clientX - box.x)), y: Math.max(40, event.clientY - box.y - 14), step }
  }
  return <>
    <canvas ref={canvas} role="img" aria-label={label}
      data-pick={Boolean(tip && onPick && steps[tip.step]?.blocked)}
      onPointerMove={describe && ((event) => setTip(locate(event)))} onPointerLeave={() => setTip(undefined)}
      onClick={onPick && ((event) => onPick(locate(event).step))} />
    {tip && describe && <p className="glass-tip" style={{ left: tip.x, top: tip.y }}>{describe(tip.step)}</p>}
  </>
}
