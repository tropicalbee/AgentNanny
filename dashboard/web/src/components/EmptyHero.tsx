import type { ReactNode } from "react"
import { BrickMascot } from "@/components/brand/AgentNannyMark"
import { cn } from "@/lib/utils"

// An empty state with Brick: what belongs here, and optionally the one action that fills it.
export function EmptyHero({ title, text, small = false, children }: {
  title: string; text: string; small?: boolean; children?: ReactNode
}) {
  return <div className={cn("empty-hero", small && "empty-hero-small")}>
    <BrickMascot className={small ? "w-28" : "w-40"} />
    <p className="empty-title">{title}</p>
    <p className="empty-text">{text}</p>
    {children}
  </div>
}
