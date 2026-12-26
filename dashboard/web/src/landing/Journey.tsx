import { useRef, type ReactNode } from "react"
import { motion, useScroll, useTransform, type MotionValue } from "motion/react"
import { ease, mix, ramp, shown, useView, type View } from "@/landing/camera"
import { tricks } from "@/landing/content"
import { Scene } from "@/landing/Scene"
import road from "@/landing/road.webp"
import sign from "@/landing/sign.webp"

// The opening: through the barrier and past six road signs. Everything moves with transforms and opacity only.
const LENGTH = 722
const FIRST_SIGN = 200 // when the first sign stands one unit away, which is its real size
const PER_SIGN = 80
const SPACING = 1.46 // road between two signs; far enough that one is gone before the next comes out of the fog

// The camera slows down at every sign, so it can be read, and speeds up between them.
const SLOW = 0.42
function driven(now: number) {
  const signs = (now - FIRST_SIGN) / PER_SIGN
  const nearest = Math.min(Math.max(Math.round(signs), 0), tricks.length - 1)
  const away = signs - nearest, side = Math.sign(away), inside = Math.min(Math.abs(away), 0.5)
  const beyond = Math.abs(away) - inside
  return (nearest + side * (inside * (SLOW + (1 - SLOW) * 4 * inside ** 2) + beyond * (SLOW + 3 * (1 - SLOW)))) * SPACING
}

function Sign({ t, index, view, title, text }: {
  t: MotionValue<number>; index: number; view: View; title: string; text: string
}) {
  const width = Math.min(view.w * 0.3, 520)
  const offset = (index % 2 ? 1 : -1) * (view.edge + width * 0.3 + 26) // both posts stand in the grass
  const scale = useTransform(t, (now) => 1 / Math.max(1 + index * SPACING - driven(now), 0.4))
  const x = useTransform(scale, (s) => view.vanishX + offset * s)
  const y = useTransform(scale, (s) => view.horizon + view.ground * s)
  const opacity = useTransform(scale, (s) => ramp(s, 0.52, 0.76) * (1 - ramp(s, 1.3, 1.75)))
  const visibility = useTransform(opacity, shown)
  return <motion.li className="sign" style={{ x, y, scale, opacity, visibility }}>
    <div className="road-sign" style={{ width }}>
      <img src={sign} alt="" />
      <div className="road-sign-words"><h3>{title}</h3><p>{text}</p></div>
    </div>
  </motion.li>
}

// The painted centre line, moving towards the camera in true perspective.
function Dashes({ t, view }: { t: MotionValue<number>; view: View }) {
  const d = useTransform(t, (now) => {
    const gap = 0.62, length = 0.24, shift = ((driven(now) % gap) + gap) % gap
    let path = ""
    for (let i = 0; i < 10; i++) {
      const start = 0.3 + i * gap - shift, near = Math.max(start, 0.3), far = start + length
      if (far <= near) continue
      const a = 1 / near, b = 1 / far, y1 = view.horizon + view.ground * a, y2 = view.horizon + view.ground * b
      path += `M${view.vanishX - 8 * a} ${y1}L${view.vanishX + 8 * a} ${y1}L${view.vanishX + 8 * b} ${y2}L${view.vanishX - 8 * b} ${y2}Z`
    }
    return path
  })
  const opacity = useTransform(t, (now) => ramp(now, 88, 118))
  return <motion.svg className="dashes" style={{ opacity }} aria-hidden="true">
    <defs>
      <linearGradient id="dash-fog" gradientUnits="userSpaceOnUse" x1="0" x2="0" y1={view.horizon} y2={view.horizon + view.ground * 1.6}>
        <stop offset=".1" stopColor="currentColor" stopOpacity="0" /><stop offset="1" stopColor="currentColor" />
      </linearGradient>
    </defs>
    <motion.path d={d} fill="url(#dash-fog)" />
  </motion.svg>
}

export function Journey({ lift, header, hero, gate }: {
  lift: MotionValue<number>; header: ReactNode; hero: ReactNode; gate: ReactNode
}) {
  const track = useRef<HTMLDivElement>(null)
  const stage = useRef<HTMLDivElement>(null)
  const view = useView(stage)
  const { scrollYProgress } = useScroll({ target: track, offset: ["start start", "end end"] })
  const t = useTransform(scrollYProgress, (progress) => progress * LENGTH)

  const arm = useTransform([lift, t], ([hand, now]: number[]) => Math.max(hand, ease(ramp(now, 6, 46))))
  const pan = useTransform(t, (now) => view.pan * ease(ramp(now, 22, 108)))
  const push = useTransform(t, (now) => 1 + 2.2 * ramp(now, 24, 114) ** 2)
  const near = useTransform(t, (now) => 1 - ramp(now, 80, 113))
  const nearShown = useTransform(near, shown)
  const drive = useTransform(t, (now) => 1 + 0.09 * ramp(now, 100, LENGTH))
  const words = useTransform(t, (now) => 1 - ramp(now, 8, 42))
  const wordsY = useTransform(t, (now) => -70 * ramp(now, 0, 42))
  const controls = useTransform(t, (now) => 1 - ramp(now, 3, 20))
  const wordsShown = useTransform(words, shown)
  const controlsShown = useTransform(controls, shown)
  const title = useTransform(t, (now) => ramp(now, 98, 116) * (1 - ramp(now, 146, 162)))
  const titleScale = useTransform(t, (now) => mix(0.86, 1.1, ramp(now, 98, 162)))

  return <div ref={track} style={{ height: `${LENGTH + 100}svh` }}>
    <div ref={stage} className="stage pinned">
      <div className="layer" aria-hidden="true">
        <motion.div className="photo" style={{ x: pan, scale: drive }}><img className="view" src={road} alt="" /></motion.div>
      </div>
      <Dashes t={t} view={view} />
      <motion.div className="cover" style={{ opacity: near, visibility: nearShown }}><Scene lift={arm} pan={pan} zoom={push} /></motion.div>
      <motion.div className="cover front" style={{ opacity: words, y: wordsY, visibility: wordsShown }}>{header}{hero}</motion.div>
      <motion.div className="cover" style={{ opacity: controls, visibility: controlsShown }}>{gate}</motion.div>
      <motion.h2 className="drive-title" style={{ opacity: title, scale: titleScale }}>Six tricks it looks for</motion.h2>
      <ul className="signs" aria-label="Six tricks it looks for">
        {tricks.map(([name, text], index) => <Sign key={name} t={t} index={index} view={view} title={name} text={text} />)}
      </ul>
    </div>
  </div>
}
