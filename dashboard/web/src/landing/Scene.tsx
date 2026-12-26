import { motion, useTransform, type MotionValue } from "motion/react"
import arm from "@/landing/arm.webp"
import scene from "@/landing/scene.webp"

// The road photo already holds the post. The arm swings in front of it, and the post's bolt is drawn again on top of the arm.
// lift runs from 0 (closed) to 1 (open). pan and zoom move the camera; it zooms into the point where the road meets the fog.
export function Scene({ lift, pan, zoom }: { lift: MotionValue<number>; pan?: MotionValue<number>; zoom?: MotionValue<number> }) {
  const rotate = useTransform(lift, [0, 1], [0, 90])
  return <div className="layer" aria-hidden="true">
    <motion.div className="photo" style={{ x: pan, scale: zoom }}>
      <img className="view" src={scene} alt="" />
      <motion.img className="arm" src={arm} alt="" style={{ rotate }} />
      <img className="bolt" src={scene} alt="" />
    </motion.div>
  </div>
}
