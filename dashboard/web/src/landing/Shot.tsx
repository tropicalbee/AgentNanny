import { useRef, type ReactNode, type RefObject } from "react"
import { motion, useScroll, useTransform, type MotionValue } from "motion/react"
import { ramp, shown } from "@/landing/camera"

// One scene of the film. It is pinned while the page scrolls, and melts in over the last screen of the scene before it,
// so a scene should finish its own story 100 before its length ends.
export function Shot({ length, id, at = 60, label, className = "", children }: {
  length: number; id?: string; at?: number; label: string; className?: string
  children: (t: MotionValue<number>, stage: RefObject<HTMLDivElement | null>) => ReactNode
}) {
  const track = useRef<HTMLElement>(null)
  const stage = useRef<HTMLDivElement>(null)
  const { scrollYProgress } = useScroll({ target: track, offset: ["start start", "end end"] })
  const t = useTransform(scrollYProgress, (progress) => progress * length)
  const opacity = useTransform(t, (now) => ramp(now, 0, 45))
  const visibility = useTransform(opacity, shown)
  return <section ref={track} className="shot" aria-label={label} style={{ height: `${length + 100}svh`, marginTop: "-200svh" }}>
    {id && <span id={id} className="anchor" style={{ top: `${at}svh` }} />}
    <motion.div ref={stage} className={`stage pinned ${className}`} style={{ opacity, visibility }}>{children(t, stage)}</motion.div>
  </section>
}
