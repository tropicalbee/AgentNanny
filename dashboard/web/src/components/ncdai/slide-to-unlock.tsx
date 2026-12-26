// Adapted from slide-to-unlock by Chánh Đại (https://chanhdai.com/components/slide-to-unlock), MIT License.
// Changed: one component, a round handle, works from the keyboard, and reports its progress while it moves.
import { useRef } from "react"
import { ChevronRight } from "lucide-react"
import { animate, motion, useMotionValue, useMotionValueEvent, useTransform } from "motion/react"
import { cn } from "@/lib/utils"

const HANDLE = 50

export function SlideToUnlock({ label, className, onProgress, onUnlock }: {
  label: string; className?: string; onProgress?: (progress: number) => void; onUnlock: () => void
}) {
  const track = useRef<HTMLDivElement>(null)
  const x = useMotionValue(0)
  const textOpacity = useTransform(x, [0, HANDLE * 1.5], [1, 0])
  const end = () => Math.max((track.current?.offsetWidth ?? 0) - HANDLE, 1)

  useMotionValueEvent(x, "change", (value) => onProgress?.(value / end()))

  async function unlock() {
    await animate(x, end(), { duration: 0.6, ease: [0.3, 0, 0.2, 1] })
    onUnlock()
  }

  return <div data-slot="slide-to-unlock" className={cn("rounded-full bg-card p-[5px]", className)}>
    <div ref={track} className="relative flex items-center justify-center" style={{ height: HANDLE }}>
      <motion.span aria-hidden="true" className="pl-9 text-[17px] font-semibold" style={{ opacity: textOpacity }}>
        {label}
      </motion.span>
      <motion.div role="button" tabIndex={0} aria-label={label}
        className="absolute inset-y-0 left-0 flex touch-none cursor-grab items-center justify-center rounded-full bg-primary text-primary-foreground outline-none focus-visible:ring-[3px] focus-visible:ring-ring active:cursor-grabbing"
        style={{ width: HANDLE, x }}
        drag="x" dragConstraints={track} dragElastic={0} dragMomentum={false}
        onDragEnd={() => {
          if (x.get() >= end() * 0.9) void unlock()
          else animate(x, 0, { type: "spring", bounce: 0, duration: 0.35 })
        }}
        onKeyDown={(event) => {
          if (event.key !== "Enter" && event.key !== " ") return
          event.preventDefault()
          void unlock()
        }}>
        <ChevronRight aria-hidden="true" className="size-6" strokeWidth={2.4} />
      </motion.div>
    </div>
  </div>
}
