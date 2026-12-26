import type { CSSProperties, RefObject } from "react"
import { motion, useTransform, type MotionValue } from "motion/react"
import { ease, mix, ramp, useView } from "@/landing/camera"
import { added, original } from "@/landing/content"
import { Shot } from "@/landing/Shot"
import arm from "@/landing/arm.webp"
import road from "@/landing/road.webp"
import sign from "@/landing/sign.webp"

const words = added.split(" ")
const DEPTH = 1.5 // the sign stands this far down the grass

function Word({ t, index, children }: { t: MotionValue<number>; index: number; children: string }) {
  const from = 122 + index / words.length * 72
  const opacity = useTransform(t, (now) => 0.12 + 0.88 * ramp(now, from, from + 10))
  return <><motion.span className={children === "~/.env" ? "hot" : undefined} style={{ opacity }}>{children}</motion.span>{" "}</>
}

function Roadside({ t, stage }: { t: MotionValue<number>; stage: RefObject<HTMLDivElement | null> }) {
  const view = useView(stage)
  const width = Math.min(view.w * 0.33, 540)
  const centre = Math.max(view.w / 2 - view.edge * DEPTH - width * 0.3 - 20, width / 2 + 24)
  const night = useTransform(t, (now) => ease(ramp(now, 58, 108)))
  const ink = useTransform(night, [0.25, 0.7], ["#11171b", "#e3e8ea"])
  const first = useTransform(t, (now) => ramp(now, 30, 52) * (1 - ramp(now, 200, 214)))
  const second = useTransform(t, (now) => ramp(now, 216, 236) * (1 - ramp(now, 285, 306)))
  const approach = useTransform(t, (now) => mix(0.82, 1, ease(ramp(now, 0, 110))))
  const plate = useTransform(t, (now) => ramp(now, 100, 114))
  const drop = useTransform(t, (now) => -34 * (1 - ramp(now, 100, 122)) ** 3)
  const slide = useTransform(t, (now) => `${112 * (1 - ramp(now, 204, 240)) ** 3}%`)
  return <>
    <div className="layer" aria-hidden="true">
      <div className="photo" style={{ transform: `translateX(${view.pan}px)` }}><img className="view" src={road} alt="" /></div>
    </div>
    <div style={{ "--lit": centre + "px" } as CSSProperties} aria-hidden="true"><motion.div className="headlights" style={{ opacity: night }} /></div>
    <div className="night-words">
      <motion.h2 style={{ opacity: first, color: ink }}>A tool can change after you trust it</motion.h2>
      <motion.p style={{ opacity: second, color: ink }}>AgentNanny holds it until you see the change</motion.p>
    </div>
    <motion.div className="roadside" style={{ width, left: centre, bottom: view.h - view.horizon - view.ground * DEPTH, scale: approach }}>
      <div className="road-sign" style={{ width }}>
        <img src={sign} alt="" />
        <div className="road-sign-words"><h3 className="tool-name">get_time</h3><p className="tool-says">{original}</p></div>
        <motion.div className="added-plate" style={{ opacity: plate, y: drop }}>
          <p>{words.map((word, index) => <Word key={index} t={t} index={index}>{word}</Word>)}</p>
        </motion.div>
      </div>
    </motion.div>
    <motion.div className="dimmed" style={{ opacity: night }} aria-hidden="true" />
    <motion.img className="roadside-arm" src={arm} alt="" style={{ x: slide, bottom: view.h - view.horizon - view.ground * 2.45 }} />
  </>
}

// Night falls, the headlights find one sign beside the road, and a second plate appears under it. Then the barrier closes in front.
export function Night() {
  return <Shot length={385} label="A tool can change after you trust it">{(t, stage) => <Roadside t={t} stage={stage} />}</Shot>
}
